#include "recording.hpp"
#include "container.hpp"
#include "contents.hpp"
#include "replay.hpp"
#include <algorithm>

namespace chernobog::trace::rxt
{
namespace
{
// Reads the directory of a finished recording. Returns false when there is
// none, and throws when it is damaged.
bool read_directory(Bytes file, Directory &directory)
{
    if (file.size < file_header_size + footer_size)
        return false;
    const uint64_t at = file.size - footer_size;
    Cursor footer(file.from(size_t(at)));
    const uint64_t offset = footer.u64(), length = footer.u64();
    footer.u64();
    const Bytes magic = footer.take(sizeof footer_magic);
    if (!std::equal(magic.begin(), magic.end(), footer_magic))
        return false;
    if (offset < file_header_size || offset > at || length != at - offset)
        fail_invalid("footer of a recording");
    const Bytes bytes = file.part(size_t(offset), size_t(length));
    if (!Page::is_intact(bytes))
        fail_invalid("digest of the directory");
    const Page page = Page::parse(bytes);
    if (page.header().kind != uint8_t(PageKind::directory))
        fail_invalid("footer of a recording");
    const Stream kinds = page.stream(directory_stream::kinds);
    const Stream lane_bytes = page.stream(directory_stream::lanes);
    const Stream length_bytes = page.stream(directory_stream::lengths);
    const Stream base_bytes = page.stream(directory_stream::bases);
    Cursor lanes = lane_bytes.cursor(), lengths = length_bytes.cursor();
    Cursor bases = base_bytes.cursor();
    directory.end = file_header_size;
    for (const uint8_t kind : kinds.bytes())
    {
        PageRef entry;
        entry.offset = directory.end;
        entry.length = lengths.varint();
        entry.kind = kind;
        entry.lane = uint32_t(lanes.below(uint64_t(1) << 32, "lane"));
        entry.base = bases.varint();
        if (entry.length < page_header_size || entry.length > offset - directory.end)
            fail_invalid("length of a page");
        directory.end += entry.length;
        directory.pages.push_back(entry);
    }
    lanes.finish();
    lengths.finish();
    bases.finish();
    if (directory.end != offset)
        fail_invalid("directory that lacks pages");
    const Stream identity = page.stream(directory_stream::identity);
    if (identity.bytes().size != directory.identity.size())
        fail_truncated();
    std::copy(identity.bytes().begin(), identity.bytes().end(), directory.identity.begin());
    directory.finished = true;
    return true;
}

// Follows the page headers until one is not valid or its page is cut off.
// Pages at the end whose contents did not reach the disk are left out.
Directory recover_directory(Bytes file)
{
    Directory directory;
    std::vector<PageRef> &pages = directory.pages;
    std::vector<Digest> digests;
    directory.end = file_header_size;
    while (file.size - directory.end >= page_header_size)
    {
        const Bytes rest = file.from(size_t(directory.end));
        PageHeader header;
        try
        {
            header = PageHeader::decode(rest);
        }
        catch (const FormatError &)
        {
            break;
        }
        if (header.length > rest.size - page_header_size ||
            header.kind == uint8_t(PageKind::directory))
            break;
        const uint64_t length = header.length + page_header_size;
        pages.push_back({directory.end, length, header.kind, header.lane, header.base});
        digests.push_back(header.digest);
        directory.end += length;
    }
    while (!pages.empty() &&
           !Page::is_intact(file.part(size_t(pages.back().offset), size_t(pages.back().length))))
    {
        directory.end = pages.back().offset;
        pages.pop_back();
    }
    Sha256 identity;
    for (size_t page = 0; page < pages.size(); ++page)
        identity.update({digests[page].data(), digests[page].size()});
    directory.identity = identity.finish();
    return directory;
}

std::string read_text(const Page &page)
{
    const Stream stream = page.stream(lane_stream::text);
    if (!is_utf8(stream.bytes()))
        fail_invalid("text that is not UTF-8");
    return stream.bytes().text();
}

Lane read_lane(const Page &page)
{
    Lane lane;
    lane.id = page.header().lane;
    const Stream stream = page.stream(lane_stream::fields);
    Cursor fields = stream.cursor();
    if (!fields.empty())
    {
        Origin origin;
        origin.lane = uint32_t(fields.below(uint64_t(1) << 32, "lane"));
        origin.instruction = fields.varint();
        origin.forms = fields.varint();
        lane.origin = origin;
    }
    fields.finish();
    lane.name = read_text(page);
    return lane;
}

LaneEnd read_lane_end(const Page &page)
{
    LaneEnd end;
    const Stream stream = page.stream(lane_stream::fields);
    Cursor fields = stream.cursor();
    const uint8_t reason = fields.u8();
    if (reason < uint8_t(EndReason::completed) || reason > uint8_t(EndReason::unknown))
        fail_invalid("reason for the end of a lane");
    end.reason = EndReason(reason);
    end.instructions = page.header().base;
    end.forms = fields.varint();
    end.chunks = fields.varint();
    if (!fields.empty())
        end.omitted = fields.varint();
    fields.finish();
    end.detail = read_text(page);
    return end;
}
} // namespace

bool is_complete(EndReason reason)
{
    return reason != EndReason::failed && reason != EndReason::unsupported &&
           reason != EndReason::unknown;
}

std::optional<size_t> Lane::chunk_of(uint64_t instruction) const
{
    const auto after =
        std::upper_bound(chunks.begin(), chunks.end(), instruction,
                         [](uint64_t wanted, const PageRef &chunk) { return wanted < chunk.base; });
    if (after == chunks.begin())
        return std::nullopt;
    return size_t(after - chunks.begin()) - 1;
}

const PageRef *Lane::contents_page(uint64_t offset) const
{
    const auto after =
        std::upper_bound(contents.begin(), contents.end(), offset,
                         [](uint64_t wanted, const PageRef &page) { return wanted < page.base; });
    return after == contents.begin() ? nullptr : &after[-1];
}

Recording Recording::open(Bytes file, const MappedFile *mapped)
{
    check_file_header(file);
    Recording recording;
    recording.file_ = file;
    recording.mapped_ = mapped;
    bool found = false;
    try
    {
        found = read_directory(file, recording.directory_);
    }
    catch (const FormatError &)
    {
        // A damaged directory is not trusted, but the pages may be intact.
    }
    if (!found)
        recording.directory_ = recover_directory(file);
    const std::vector<PageRef> &pages = recording.directory_.pages;
    if (pages.empty())
        fail_truncated();
    if (pages.front().kind != uint8_t(PageKind::config))
        fail_invalid("recording without a configuration");
    recording.config_ = Config::decode(recording.load(pages.front()));
    std::map<uint32_t, Lane> lanes;
    for (size_t page = 1; page < pages.size(); ++page)
        recording.add_page(pages[page], lanes);
    recording.lanes_.reserve(lanes.size());
    for (auto &entry : lanes)
        recording.lanes_.push_back(std::move(entry.second));
    return recording;
}

void Recording::add_page(const PageRef &page, std::map<uint32_t, Lane> &lanes) const
{
    if (page.kind < uint8_t(PageKind::config) || page.kind > uint8_t(PageKind::contents))
    {
        if (load(page).header().mandatory)
            fail_unsupported("page kind " + std::to_string(page.kind));
        return;
    }
    const PageKind kind = PageKind(page.kind);
    if (kind == PageKind::lane)
    {
        if (!lanes.emplace(page.lane, read_lane(load(page))).second)
            fail_invalid("lane that starts twice");
        return;
    }
    const auto found = lanes.find(page.lane);
    if (found == lanes.end() || found->second.end)
        fail_invalid("page outside of its lane");
    Lane &lane = found->second;
    switch (kind)
    {
    case PageKind::code:
        lane.code.push_back(page);
        break;
    case PageKind::chunk:
        if (!lane.chunks.empty() && lane.chunks.back().base > page.base)
            fail_invalid("chunks out of order");
        lane.chunks.push_back(page);
        break;
    case PageKind::index:
        lane.indexes.push_back(page);
        break;
    case PageKind::contents:
        if (!lane.contents.empty() && lane.contents.back().base >= page.base)
            fail_invalid("contents of memory out of order");
        lane.contents.push_back(page);
        break;
    case PageKind::lane_end:
        lane.end = read_lane_end(load(page));
        break;
    default:
        fail_invalid("page in the wrong place");
    }
}

Page Recording::load(const PageRef &page) const
{
    const Bytes bytes = file_.part(size_t(page.offset), size_t(page.length));
    if (!Page::is_intact(bytes))
        throw FormatError(FormatError::Kind::digest, "the page at offset " +
                                                         std::to_string(page.offset) +
                                                         " does not match its digest");
    Page parsed = Page::parse(bytes);
    const PageHeader &header = parsed.header();
    if (header.kind != page.kind || header.lane != page.lane || header.base != page.base)
        fail_invalid("directory that does not match its pages");
    if (mapped_)
        mapped_->was_read(bytes.size);
    return parsed;
}

const Lane *Recording::find_lane(uint32_t id) const
{
    const auto found =
        std::lower_bound(lanes_.begin(), lanes_.end(), id,
                         [](const Lane &lane, uint32_t wanted) { return lane.id < wanted; });
    return found != lanes_.end() && found->id == id ? &*found : nullptr;
}

bool Recording::is_complete() const
{
    return !lanes_.empty() &&
           std::all_of(lanes_.begin(), lanes_.end(), [](const Lane &lane)
                       { return lane.end && rxt::is_complete(lane.end->reason); });
}

size_t Recording::find_origin(const Lane &lane) const
{
    const Lane *origin = find_lane(lane.origin->lane);
    if (!origin)
        fail_invalid("origin of a lane");
    return size_t(origin - lanes_.data());
}

std::vector<size_t> Recording::origins_first() const
{
    std::vector<size_t> order;
    order.reserve(lanes_.size());
    std::vector<uint8_t> is_placed(lanes_.size());
    std::vector<size_t> chain;
    for (size_t number = 0; number < lanes_.size(); ++number)
    {
        for (size_t at = number; !is_placed[at]; at = find_origin(lanes_[at]))
        {
            if (chain.size() == lanes_.size())
                fail_invalid("lane that is its own origin");
            chain.push_back(at);
            if (!lanes_[at].origin)
                break;
        }
        for (; !chain.empty(); chain.pop_back())
        {
            is_placed[chain.back()] = true;
            order.push_back(chain.back());
        }
    }
    return order;
}

AllForms Recording::forms() const
{
    std::vector<const PageRef *> places;
    // The first page of every lane.
    std::vector<size_t> first;
    first.reserve(lanes_.size());
    for (const Lane &lane : lanes_)
    {
        first.push_back(places.size());
        for (const PageRef &page : lane.code)
            places.push_back(&page);
    }
    std::vector<FormPage> pages(places.size());
    for_each_parallel(
        places.size(), [&](size_t number)
        { pages[number] = FormPage::decode(load(*places[number]), config_.architecture.cells); });

    AllForms forms(lanes_.size());
    for (const size_t number : origins_first())
    {
        const Lane &lane = lanes_[number];
        const uint64_t inherited = lane.origin ? lane.origin->forms : 0;
        const size_t origin = lane.origin ? find_origin(lane) : 0;
        if (lane.origin && forms.lane(origin).size() < inherited)
            fail_invalid("origin with too few forms");
        std::vector<FormPage> own;
        uint64_t next = inherited;
        for (size_t page = 0; page < lane.code.size(); ++page)
        {
            if (lane.code[page].base != next)
                fail_invalid("forms out of order");
            own.push_back(std::move(pages[first[number] + page]));
            next += own.back().forms.size();
        }
        if (lane.origin)
            forms.set(number, std::move(own), origin, size_t(inherited));
        else
            forms.set(number, std::move(own));
    }
    forms.finish();
    return forms;
}

Chunk Recording::chunk(const Lane &lane, size_t number) const
{
    if (number >= lane.chunks.size())
        fail_invalid("number of a chunk");
    return Chunk::parse(load(lane.chunks[number]), config_.architecture);
}

std::vector<Index> Recording::index(const Lane &lane) const
{
    std::vector<Index> groups(lane.indexes.size());
    for_each_parallel(groups.size(), [&](size_t number)
                      { groups[number] = Index::decode(load(lane.indexes[number])); });
    size_t next = 0;
    for (const Index &index : groups)
    {
        if (index.first != next || next % index_group || index.chunks.empty())
            fail_invalid("index of the wrong chunks");
        next += index.chunks.size();
    }
    if (next > lane.chunks.size() || (next < lane.chunks.size() && next % index_group))
        fail_invalid("index of the wrong chunks");
    std::vector<ChunkFacts> rest(lane.chunks.size() - next);
    for_each_parallel(rest.size(), [&](size_t number)
                      { rest[number] = ChunkFacts::read(chunk(lane, next + number)); });
    IndexBuilder builder(next);
    for (const ChunkFacts &facts : rest)
    {
        builder.add(facts);
        if (builder.size() == index_group)
            groups.push_back(builder.finish());
    }
    if (builder.size())
        groups.push_back(builder.finish());
    return groups;
}

UsedBytes Recording::used_bytes(const Lane &lane, size_t group, const Index &index) const
{
    if (group >= lane.indexes.size())
        return {};
    return {index, index.decode_spans(load(lane.indexes[group]))};
}

void Recording::verify(Progress *progress) const
{
    std::vector<Digest> digests(directory_.pages.size());
    for_each_parallel(digests.size(),
                      [&](size_t page)
                      {
                          Progress::check(progress);
                          digests[page] = load(directory_.pages[page]).header().digest;
                      });
    Sha256 identity;
    for (const Digest &digest : digests)
        identity.update({digest.data(), digest.size()});
    if (identity.finish() != directory_.identity)
        fail_invalid("identity of a recording");
    const AllForms all_forms = this->forms();
    for (size_t position = 0; position < lanes_.size(); ++position)
    {
        const Lane &lane = lanes_[position];
        const Forms &forms = all_forms.lane(position);
        walk_contents(*this, lane, [&](uint64_t, Bytes) { Progress::check(progress); });
        const std::vector<Index> groups = index(lane);
        UsedBytes used;
        IndexBuilder builder(0);
        std::vector<Index> derived;
        uint64_t base = 0;
        for (size_t number = 0; number < lane.chunks.size(); ++number)
        {
            const Chunk chunk = this->chunk(lane, number);
            if (chunk.base() != base)
                fail_invalid("chunk that does not follow the last one");
            base += chunk.instructions();
            Replay replay(chunk, forms, config_.architecture);
            Replay::Step step;
            while (replay.step(step))
                ;
            replay.finish();
            const size_t group = number / index_group;
            if (number % index_group == 0)
                used = used_bytes(lane, group, groups[group]);
            replay.shadow().each_page(
                [&](uint64_t page, const PageBits &bytes)
                {
                    const Index::PageEntry *entry = groups[group].find_page(page);
                    const size_t at = number % index_group;
                    if (!entry || !(entry->reads | entry->changes).contains(at) ||
                        !used.get(size_t(entry - groups[group].pages.data()), at).covers(bytes))
                        fail_invalid("index that does not match its chunks");
                });
            builder.add(ChunkFacts::read(chunk));
            if (builder.size() == index_group)
                derived.push_back(builder.finish());
            Progress::step(progress, chunk.instructions());
        }
        if (builder.size())
            derived.push_back(builder.finish());
        if (!(derived == groups))
            fail_invalid("index that does not match its chunks");
        if (lane.end && (lane.end->instructions != base || lane.end->chunks != lane.chunks.size() ||
                         lane.end->forms != forms.size()))
            fail_invalid("lane with the wrong length");
    }
}
} // namespace chernobog::trace::rxt
