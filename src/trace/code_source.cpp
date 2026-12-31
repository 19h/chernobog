#include "code_source.hpp"
#include "common/simd.h"
#include "query.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <numeric>

namespace chernobog::trace
{
namespace
{
using Writer = CodeSource::Kind;
using Time = MemoryWalk::Time;
using Touch = MemoryWalk::Touch;

constexpr uint64_t page_mask = rxt::page_size - 1;

// Longer instructions do not exist.
uint32_t size_of(const rxt::Form &form)
{
    return uint32_t(std::min<size_t>(form.bytes.size(), 64));
}
} // namespace

void CodeSources::Found::add(const Found &other)
{
    if (other.kind == Writer::none)
        return;
    differs |= other.differs;
    // A write that the recording has says more than one that must have been there.
    if (kind != Writer::none && std::make_tuple(other.kind != Writer::unknown, other.order) <=
                                    std::make_tuple(kind != Writer::unknown, order))
        return;
    kind = other.kind;
    event = other.event;
    order = other.order;
}

// Searches one page back from the last instruction that ran in it.
class CodeSources::PageSearch
{
  public:
    // `depth` tells how many processes are between the lane and the one of the
    // instructions.
    PageSearch(const CodeSources &sources, Page &page, int depth)
        : sources_(sources), page_(page), pieces_(page.pieces), depth_(depth),
          walk_(sources.store_, page.event, Moment::before,
                {page.place.address, rxt::page_size, page.place.is_physical}, sources.progress_)
    {
    }

    void run()
    {
        std::sort(pieces_.begin(), pieces_.end(), [](const Piece &one, const Piece &other)
                  { return std::tie(one.chunk, one.end) < std::tie(other.chunk, other.end); });
        search();
        for (Piece &piece : pieces_)
            if (piece.found.kind == Writer::none && find_memory(piece) && needs_writer())
                piece.found.kind = Writer::unknown;
    }

  private:
    // The last write of a byte in a chunk.
    struct Byte
    {
        static constexpr Time never = ~Time(0);

        Time time = never;
        Writer kind = Writer::none;
        bool is_known = false;
        uint8_t value = 0;
    };

    // See `CodeSources::find_memory`. All of a page is in the same mapping.
    const std::optional<MappedMemory> &find_memory(const Piece &piece)
    {
        const bool is_there = memory_ && memory_->begin <= piece.instruction &&
                              (!memory_->end || piece.instruction < *memory_->end);
        if (!is_there)
        {
            memory_ = sources_.find_memory(page_, piece);
            needs_writer_.reset();
        }
        return memory_;
    }

    // Whether code in the last memory that `find_memory` has found must have been
    // written after the program got it.
    bool needs_writer()
    {
        if (!needs_writer_)
        {
            const rxt::MapEvent &source = *memory_->source;
            const bool has_contents = source.offset || !source.name.empty();
            const bool is_shared = memory_->access & rxt::access::shared;
            needs_writer_ =
                (!has_contents || is_shared) && sources_.is_new(page_.place.lane, memory_->begin);
        }
        return *needs_writer_;
    }

    void search()
    {
        // Those before `begin` are in earlier chunks.
        size_t begin = pieces_.size();
        while (begin || !waiting_.empty())
        {
            const uint32_t chunk = waiting_.empty() ? pieces_[begin - 1].chunk : next_chunk_;
            const size_t end = begin;
            while (begin && pieces_[begin - 1].chunk == chunk)
                --begin;
            search(chunk, begin, end);
            if (!chunk)
                return;
            next_chunk_ = chunk - 1;
        }
    }

    // Looks for the bytes that are missing in front of this chunk, and for those of the
    // pieces from `begin` to before `end`, which are in it.
    void search(uint32_t chunk, size_t begin, size_t end)
    {
        for (size_t at = begin; at < end; ++at)
            set_wanted(pieces_[at], 1);
        const auto matters = [&](size_t first, size_t last)
        { return std::memchr(wanted_.data() + first, 1, last - first + 1) != nullptr; };
        if (const std::optional<MemoryWalk::Plan> plan = walk_.plan(chunk, matters, false))
        {
            read(*plan, chunk, begin, end);
            // Several pieces can have the same byte.
            wanted_.fill(0);
            const auto is_done = [&](size_t at) { return !pieces_[at].missing; };
            waiting_.erase(std::remove_if(waiting_.begin(), waiting_.end(), is_done),
                           waiting_.end());
            for (const size_t at : waiting_)
                set_wanted(pieces_[at], 1);
        }
        for (size_t at = begin; at < end; ++at)
            if (pieces_[at].missing)
            {
                waiting_.push_back(at);
                set_wanted(pieces_[at], 1);
            }
    }

    void set_wanted(const Piece &piece, uint8_t value)
    {
        for (uint64_t bits = piece.missing; bits; bits &= bits - 1)
            wanted_[piece.offset + simd::ctz64(bits)] = value;
    }

    void read(const MemoryWalk::Plan &plan, uint32_t chunk, size_t begin, size_t end)
    {
        bytes_.fill({});
        const Store &store = sources_.store_;
        const Store::Segment &segment = store.segments()[plan.segment];
        const uint64_t base = store.recording().lanes()[segment.lane].chunks[chunk].base;
        size_t next = begin;
        const auto settle_until = [&](Time time)
        {
            for (; next < end && pieces_[next].end <= time; ++next)
                settle(pieces_[next], plan.segment, chunk, base);
        };
        // Nobody asks for something that happened behind the last instruction.
        const Time limit = waiting_.empty() ? pieces_[end - 1].end : ~Time(0);
        walk_.run(plan, 0, limit,
                  [&](const Touch &touch, const MemoryWalk::View *, size_t first, size_t last,
                      const uint8_t *bytes)
                  {
                      settle_until(touch.time);
                      // After a gap, nobody knows what happened to the memory.
                      const bool is_gap = touch.kind == Touch::Kind::gap || touch.is_everywhere;
                      if (touch.is_look() || (is_gap && page_.is_elsewhere))
                          return true;
                      Byte byte;
                      byte.time = touch.time;
                      byte.is_known = bytes;
                      if (!is_gap)
                          byte.kind = touch.kind == Touch::Kind::write ? Writer::instruction
                                                                       : Writer::system;
                      for (size_t at = first; at < last; ++at)
                      {
                          byte.value = bytes ? bytes[at - first] : 0;
                          bytes_[at] = byte;
                      }
                      return true;
                  });
        settle_until(~Time(0));
        for (const size_t at : waiting_)
            settle(pieces_[at], plan.segment, chunk, base);
    }

    // Takes what is known about the bytes at this moment.
    void settle(Piece &piece, size_t segment, uint32_t chunk, uint64_t base)
    {
        for (uint64_t bits = piece.missing; bits; bits &= bits - 1)
        {
            const unsigned number = simd::ctz64(bits);
            const Byte &byte = bytes_[piece.offset + number];
            if (byte.time == Byte::never)
                continue;
            piece.missing &= ~(uint64_t(1) << number);
            if (byte.kind == Writer::none)
                continue;
            // What was mapped later has replaced it. That happens after the other changes
            // in front of the same instruction.
            const uint64_t instruction = base + byte.time / 2;
            if (!page_.is_elsewhere && find_memory(piece) &&
                (instruction < memory_->begin ||
                 (instruction == memory_->begin && byte.kind == Writer::system)))
                continue;
            Found found;
            found.kind = byte.kind;
            found.event = walk_.event_at(segment, byte.time);
            found.order = {-depth_, chunk, byte.time};
            found.differs = byte.is_known && byte.value != piece.form->bytes[piece.first + number];
            piece.found.add(found);
        }
    }

    const CodeSources &sources_;
    const Page &page_;
    std::vector<Piece> &pieces_;
    const int depth_;
    const MemoryWalk walk_;
    // See `find_memory` and `needs_writer`.
    std::optional<MappedMemory> memory_;
    std::optional<bool> needs_writer_;
    // Pieces of later chunks that still miss a byte, and the chunk to look at for them.
    std::vector<size_t> waiting_;
    uint32_t next_chunk_ = 0;
    // One for each byte of the page: whether a piece misses it.
    std::array<uint8_t, rxt::page_size> wanted_{};
    std::array<Byte, rxt::page_size> bytes_;
};

CodeSources::CodeSources(const Store &store, std::vector<CodeUse> uses, Progress *progress)
    : store_(store), history_(store.history(progress)), progress_(progress), uses_(std::move(uses)),
      places_(uses_.size()), next_places_(uses_.size()), has_no_page_(uses_.size())
{
    if (store_.recording().config().has(rxt::Capability::translations))
        store_.translations(progress);
    // By the process and the recorder's number.
    std::map<std::pair<uint64_t, uint64_t>, uint32_t> processes;
    for (const AddressSpace &space : history_.spaces())
    {
        const uint32_t number = uint32_t(memories_.size());
        const AddressSpace::OfProcess *const process = space.process();
        memories_.push_back(
            process
                ? processes.try_emplace({process->process, process->number}, number).first->second
                : number);
    }
    std::vector<size_t> order(uses_.size());
    std::iota(order.begin(), order.end(), size_t(0));
    std::sort(order.begin(), order.end(),
              [&](size_t one, size_t other) { return uses_[one].event < uses_[other].event; });
    // Those of a segment belong together.
    std::vector<size_t> starts;
    uint64_t segment_end = 0;
    for (size_t at = 0; at < order.size(); ++at)
    {
        const uint64_t event = uses_[order[at]].event;
        if (event < segment_end)
            continue;
        starts.push_back(at);
        segment_end = store_.segments()[store_.segment_of(event)].end();
    }
    starts.push_back(order.size());
    for_each_parallel(starts.size() - 1,
                      [&](size_t number)
                      {
                          Progress::check(progress_);
                          find_places(order, starts[number], starts[number + 1]);
                      });
}

void CodeSources::find_places(const std::vector<size_t> &order, size_t begin, size_t end)
{
    const bool is_machine = store_.recording().config().has(rxt::Capability::translations);
    const size_t number = store_.segment_of(uses_[order[begin]].event);
    const Store::Segment &segment = store_.segments()[number];
    const std::shared_ptr<const Section> section = store_.section(number, false);
    const std::vector<rxt::Event> &events = section->chunk.events();
    Setting setting = history_.start(number);
    std::optional<rxt::Tables> tables = history_.tables(setting);
    size_t passed = 0;
    // The last page, and where it was then.
    uint64_t last_page = 0;
    size_t last_passed = ~size_t(0);
    std::optional<rxt::Place> last_place;
    const auto find = [&](uint64_t address, uint8_t &has_no_page)
    {
        CodePlace place{false, segment.lane, setting.space, address, std::nullopt};
        if (setting.space)
            place.memory = memories_[*setting.space];
        if (!is_machine)
            return place;
        const uint64_t page = address >> rxt::page_bits;
        if (last_passed != passed || last_page != page)
            last_place = store_.translations().find(segment.lane, tables, page,
                                                    Translations::time_at(segment.chunk, passed));
        last_passed = passed;
        last_page = page;
        has_no_page |= !last_place;
        if (last_place && !last_place->is_device)
        {
            place.is_physical = true;
            place.address = last_place->frame << rxt::page_bits | (address & page_mask);
        }
        return place;
    };
    for (size_t at = begin; at < end; ++at)
    {
        const CodeUse &use = uses_[order[at]];
        const uint64_t position = use.event - segment.first;
        for (; passed < events.size() && events[passed].position <= position; ++passed)
        {
            const std::optional<uint32_t> space = setting.space;
            history_.apply(segment.lane, events[passed], setting);
            if (space != setting.space)
                tables = history_.tables(setting);
        }
        const uint64_t address = use.form->address, offset = address & page_mask;
        uint8_t &has_no_page = has_no_page_[order[at]];
        places_[order[at]] = find(address, has_no_page);
        if (offset + size_of(*use.form) > rxt::page_size)
            next_places_[order[at]] = find(address - offset + rxt::page_size, has_no_page);
    }
}

std::vector<CodeSources::Page> CodeSources::split(const std::vector<size_t> &wanted) const
{
    const bool is_machine = store_.recording().config().has(rxt::Capability::translations);
    std::map<std::pair<uint32_t, CodePlace>, Page> pages;
    for (size_t at = 0; at < wanted.size(); ++at)
    {
        const CodeUse &use = uses_[wanted[at]];
        const Store::Segment &segment = store_.segments()[store_.segment_of(use.event)];
        const uint32_t position = uint32_t(use.event - segment.first);
        Piece piece;
        piece.use = at;
        piece.form = use.form;
        piece.chunk = segment.chunk;
        piece.end = MemoryWalk::time_of(position);
        piece.instruction =
            store_.recording().lanes()[segment.lane].chunks[segment.chunk].base + position;
        const auto add = [&](CodePlace place, uint32_t size)
        {
            // Nobody knows which memory it was.
            if (!size || (is_machine && !place.is_physical))
                return;
            piece.offset = uint32_t(place.address & page_mask);
            piece.missing = size == 64 ? ~uint64_t(0) : (uint64_t(1) << size) - 1;
            place.address -= piece.offset;
            Page &page = pages[{place.lane, place}];
            page.place = place;
            page.event = use.event;
            page.pieces.push_back(piece);
        };
        const uint32_t size = size_of(*use.form);
        const CodePlace &place = places_[wanted[at]];
        const uint32_t here =
            uint32_t(std::min<uint64_t>(size, rxt::page_size - (place.address & page_mask)));
        add(place, here);
        piece.first = here;
        if (const std::optional<CodePlace> &next = next_places_[wanted[at]])
            add(*next, size - here);
    }
    std::vector<Page> list;
    for (auto &[key, page] : pages)
        list.push_back(std::move(page));
    return list;
}

std::optional<MappedMemory> CodeSources::find_memory(const Page &page, const Piece &piece) const
{
    if (page.place.is_physical)
        return std::nullopt;
    return history_.find_memory(page.place.lane, piece.instruction, page.place.space,
                                page.place.address + piece.offset);
}

bool CodeSources::is_new(uint32_t lane, uint64_t instruction) const
{
    // The span of an instruction, and whether that is the first one in it.
    const auto find = [&](uint64_t number)
    {
        const uint64_t event = *store_.event_of(lane, number);
        const size_t segment = store_.segment_of(event);
        const uint32_t position = uint32_t(event - store_.segments()[segment].first);
        const Span span = store_.section(segment, false)->span_at(position);
        return std::make_pair(span, span.begin == position);
    };
    if (!instruction)
        return false;
    const auto [span, is_first] = find(instruction);
    return span.window == find(instruction - 1).first.window && !(is_first && span.after_gap);
}

std::vector<CodeSources::Page> CodeSources::find_origins(const std::vector<Page> &pages) const
{
    std::vector<Page> origins;
    for (const Page &page : pages)
    {
        const std::optional<uint64_t> event =
            history_.find_origin(page.place.lane, page.place.space);
        if (!event)
            continue;
        const Store::Segment &segment = store_.segments()[store_.segment_of(*event)];
        const uint64_t begin = history_.spaces()[*page.place.space].process()->begin;
        Page origin;
        origin.place = page.place;
        origin.place.lane = segment.lane;
        origin.place.space = SettingReader(store_).setting(*event).space;
        origin.place.memory = origin.place.space
                                  ? std::optional<uint32_t>(memories_[*origin.place.space])
                                  : std::nullopt;
        origin.event = *event;
        for (Piece piece : page.pieces)
        {
            // When nothing is known about its bytes any more, the origin still knows
            // whether the memory was empty.
            if (!piece.missing && piece.found.kind != Writer::none)
                continue;
            const std::optional<MappedMemory> memory = find_memory(page, piece);
            if (memory && memory->begin > begin)
                continue;
            piece.chunk = segment.chunk;
            // What its last instruction wrote is there, too.
            piece.end = MemoryWalk::time_before(uint32_t(*event - segment.first) + 1);
            piece.instruction = store_.instruction_of(*event);
            piece.found = {};
            origin.pieces.push_back(piece);
        }
        if (!origin.pieces.empty())
            origins.push_back(std::move(origin));
    }
    return origins;
}

std::vector<CodeSources::Page> CodeSources::find_others(const std::vector<Page> &pages) const
{
    std::vector<Page> others;
    for (const Page &page : pages)
    {
        // `event` finds the page there.
        const auto add = [&](const std::optional<uint32_t> &space, uint64_t event)
        {
            const uint32_t lane = store_.segments()[store_.segment_of(event)].lane;
            const Store::Segment &last = store_.segments()[store_.lane(lane).segments.back()];
            const uint64_t end =
                store_.recording().lanes()[lane].chunks[last.chunk].base + last.instructions;
            Page &other = others.emplace_back(page);
            other.place.lane = lane;
            other.place.space = space;
            other.event = event;
            other.is_elsewhere = true;
            for (Piece &piece : other.pieces)
            {
                piece.chunk = last.chunk;
                piece.end = ~MemoryWalk::Time(0);
                piece.instruction = end - 1;
                piece.found = {};
            }
        };
        if (page.place.is_physical)
        {
            for (uint32_t lane = 0; lane < store_.recording().lanes().size(); ++lane)
                if (const std::optional<uint64_t> event = store_.event_of(lane, 0);
                    event && lane != page.place.lane)
                    add(std::nullopt, *event);
            continue;
        }
        // A lane also has the address space of its origin, in which nothing runs.
        for (uint32_t space = 0; page.place.memory && space < memories_.size(); ++space)
            if (memories_[space] == *page.place.memory && space != *page.place.space &&
                history_.spaces()[space].instructions)
                add(space, history_.spaces()[space].first);
    }
    return others;
}

void CodeSources::search(std::vector<Page> &pages, int depth) const
{
    if (progress_)
        progress_->start(pages.size());
    for_each_parallel(pages.size(),
                      [&](size_t number)
                      {
                          Progress::step(progress_, 1);
                          PageSearch(*this, pages[number], depth).run();
                      });
}

std::vector<CodeSource> CodeSources::find(const std::vector<size_t> &wanted) const
{
    if (!store_.recording().config().has(rxt::Capability::writes))
        throw UnavailableError("the recording does not have the memory writes");
    std::vector<Found> found(wanted.size()), elsewhere(wanted.size());
    const auto add = [](std::vector<Found> &all, const std::vector<Page> &pages)
    {
        for (const Page &page : pages)
            for (const Piece &piece : page.pieces)
                all[piece.use].add(piece.found);
    };
    std::vector<Page> pages = split(wanted);
    for (int depth = 0; !pages.empty(); ++depth)
    {
        // For the bytes that are still missing.
        std::vector<Page> others = find_others(pages);
        search(pages, depth);
        add(found, pages);
        search(others, depth);
        add(elsewhere, others);
        pages = find_origins(pages);
    }
    std::vector<CodeSource> sources;
    for (size_t at = 0; at < found.size(); ++at)
    {
        const Found &one = found[at];
        const Writer other = elsewhere[at].kind;
        Writer kind = one.differs ? Writer::unknown : one.kind;
        // A write of another thread can be the last one. That it got new memory there
        // only matters when nothing has written it.
        const bool is_open = other != Writer::none && kind != Writer::unknown &&
                             (other != Writer::unknown || kind == Writer::none);
        if (is_open)
            kind = Writer::unknown;
        else if (kind == Writer::none && has_no_page_[wanted[at]])
            kind = Writer::no_page;
        sources.push_back({kind, is_open ? std::nullopt : one.event});
    }
    return sources;
}
} // namespace chernobog::trace
