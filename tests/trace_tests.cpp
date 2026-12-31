#include "trace/rxt/replay.hpp"
#include "trace/rxt/transcript.hpp"
#include "trace/rxt/writer.hpp"
#include "trace/state.hpp"
#include "trace/wide.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <sstream>
#include <thread>

using namespace chernobog::trace;

namespace
{
std::atomic<int> failures{0};

void check(bool condition, const std::string &description)
{
    if (condition)
        return;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
}

using File = std::vector<uint8_t>;

Bytes view(const File &file) { return {file.data(), file.size()}; }

std::string hex(const Digest &digest, size_t length) { return to_hex({digest.data(), length}); }

std::string outcome(const File &file)
{
    try
    {
        return hex(rxt::transcript_digest(rxt::Recording::open(view(file))), 8);
    }
    catch (const FormatError &)
    {
        return "error";
    }
}

// Changes a byte of a page and corrects the digest of the page. The page after
// the last one is the directory.
File flip(File file, size_t page, size_t offset, uint8_t mask)
{
    const rxt::Recording recording = rxt::Recording::open(view(file));
    const rxt::Directory &directory = recording.directory();
    size_t start = size_t(directory.end), length = file.size() - 32 - start;
    if (page < directory.pages.size())
    {
        start = size_t(directory.pages[page].offset);
        length = size_t(directory.pages[page].length);
    }
    uint8_t *const bytes = file.data() + start;
    bytes[offset] ^= mask;
    Sha256 digest;
    digest.update({bytes, 32});
    digest.update({bytes + 64, length - 64});
    const Digest corrected = digest.finish();
    std::copy(corrected.begin(), corrected.end(), bytes + 32);
    return file;
}

File read_file(const std::string &path)
{
    std::ifstream stream(path, std::ios::binary);
    return File(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

void write_registers(const RegisterState &registers, Output &found)
{
    found.varint(registers.context);
    for (const Cells &cells : registers.before)
        for (const std::optional<uint64_t> &cell : cells)
        {
            found.u8(cell.has_value());
            if (cell)
                found.sized(*cell, 8);
        }
}

// The memory before an event, as far as something before the event tells it.
void write_memory(const MemoryState &memory, uint64_t event, Output &found)
{
    for (const MemoryPart &part : memory.parts)
    {
        // What the instruction and later ones read is not told by what precedes them.
        const bool is_access = part.evidence == Evidence::read || part.evidence == Evidence::write;
        const bool is_earlier = part.evidence == Evidence::change ||
                                part.evidence == Evidence::contents ||
                                (is_access && part.event != event);
        const bool is_told = !part.bytes.empty() && part.is_certain && is_earlier;
        for (uint64_t at = 0; at < part.size; ++at)
        {
            found.u8(is_told);
            if (is_told)
                found.u8(part.bytes[size_t(at)]);
        }
    }
}

// The digest of what an instruction finds. That is its context, its registers
// and the memory at an address, or the memory at a physical address, or where
// the pages from an address on are.
std::string find_state(const File &file, const std::string &kind, uint32_t lane,
                       uint64_t instruction, uint64_t address, uint64_t count)
{
    const Store store(nullptr, view(file));
    const StateReader &reader = store.states();
    const uint64_t event = store.event_of(lane, instruction).value();
    Output found;
    if (kind == "state")
    {
        write_registers(reader.registers(event), found);
        write_memory(reader.memory(event, Moment::before, address, count), event, found);
    }
    else if (kind == "physical")
        write_memory(reader.physical_memory(event, Moment::before, address, count), event, found);
    else
        for (uint64_t page = 0; page < count; ++page)
        {
            const auto place = reader.page(event, address + page * rxt::page_size);
            found.u8(place.has_value());
            if (!place)
                continue;
            found.sized(place->frame, 8);
            found.u8(place->is_device);
        }
    const std::vector<uint8_t> bytes = found.take();
    Sha256 digest;
    digest.update({bytes.data(), bytes.size()});
    return hex(digest.finish(), 8);
}

// Recordings that every reader has to understand in the same way. Each line of
// `vectors.txt` names a file, a change to it, and what must be found.
void test_vector(const std::string &folder, const std::string &line)
{
    std::istringstream fields(line);
    std::string kind, name, expected, found;
    fields >> kind >> name;
    const File file = read_file(folder + "/" + name);
    if (kind == "whole")
    {
        fields >> expected;
        const rxt::Recording recording = rxt::Recording::open(view(file));
        found = hex(rxt::transcript_digest(recording), 32);
        recording.verify();
        check(recording.is_complete(), "complete: " + line);
    }
    else if (kind == "cut")
    {
        size_t length = 0;
        fields >> length >> expected;
        found = outcome(File(file.begin(), file.begin() + ptrdiff_t(length)));
    }
    else if (kind == "flip")
    {
        size_t page = 0, offset = 0;
        unsigned mask = 0;
        fields >> page >> offset >> mask >> expected;
        found = outcome(flip(file, page, offset, uint8_t(mask)));
    }
    else if (kind == "state" || kind == "physical" || kind == "pages")
    {
        uint32_t lane = 0;
        uint64_t instruction = 0, address = 0, count = 0;
        fields >> lane >> instruction >> address >> count >> expected;
        found = find_state(file, kind, lane, instruction, address, count);
    }
    check(!expected.empty() && found == expected, line + " but found " + found);
}

void test_vectors(const std::string &folder)
{
    std::ifstream list(folder + "/vectors.txt");
    std::vector<std::string> lines;
    for (std::string line; std::getline(list, line);)
        lines.push_back(line);
    check(lines.size() >= 2815, "the list of vectors is complete");
    std::atomic<size_t> next{0};
    std::vector<std::thread> threads;
    for (unsigned count = std::min(8u, std::max(1u, std::thread::hardware_concurrency())); count;
         --count)
        threads.emplace_back(
            [&]
            {
                for (size_t line; (line = next++) < lines.size();)
                {
                    try
                    {
                        test_vector(folder, lines[line]);
                    }
                    catch (const std::exception &error)
                    {
                        check(false, lines[line] + ": " + error.what());
                    }
                }
            });
    for (std::thread &thread : threads)
        thread.join();
}

void test_digest()
{
    const auto digest = [](const std::string &text, size_t part)
    {
        Sha256 sha;
        for (size_t at = 0; at < text.size(); at += part)
            sha.update({text.data() + at, std::min(part, text.size() - at)});
        return hex(sha.finish(), 32);
    };
    check(digest("", 1) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "SHA-256 of nothing");
    check(digest("abc", 1) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 of a short text");
    const std::string million(1000000, 'a');
    for (const size_t part : {1, 55, 64, 100, 1000000})
        check(digest(million, part) ==
                  "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
              "SHA-256 of a million letters in parts of " + std::to_string(part));
}

void test_integers()
{
    const uint8_t largest[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1};
    Cursor cursor({largest, sizeof largest});
    check(cursor.varint() == ~uint64_t(0) && cursor.empty(), "the largest integer");
    uint8_t larger[10];
    std::copy(std::begin(largest), std::end(largest), larger);
    larger[9] = 2;
    const auto rejected = [](Bytes bytes, auto read)
    {
        try
        {
            Cursor untrusted(bytes);
            read(untrusted);
            return false;
        }
        catch (const FormatError &)
        {
            return true;
        }
    };
    const auto varint = [](Cursor &bytes) { bytes.varint(); };
    check(rejected({larger, sizeof larger}, varint), "an integer of 65 bits");
    check(rejected({largest, 9}, varint), "an integer that is cut off");
    check(rejected({largest, sizeof largest}, [](Cursor &bytes) { bytes.count(8); }),
          "a count that the bytes cannot hold");
}

void test_text()
{
    const auto valid = [](const char *text) { return is_utf8({text, std::strlen(text)}); };
    for (const char *text : {"", "plain", "\xc2\x80", "\xe2\x82\xac", "\xed\x9f\xbf",
                             "\xf0\x90\x80\x80", "\xf4\x8f\xbf\xbf"})
        check(valid(text), "text in UTF-8");
    // A lone following byte, long forms, a surrogate, a number that is too
    // large, and sequences that end early.
    for (const char *text : {"\x80", "\xc0\x80", "\xe0\x80\x80", "\xf0\x8f\x80\x80", "\xed\xa0\x80",
                             "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xc3", "\xe2\x82", "\xe2x"})
        check(!valid(text), "bytes that are not UTF-8");
}

void test_wide_numbers()
{
    uint64_t state = 1;
    const auto random = [&state]
    {
        state = state * 0x5851f42d4c957f2d + 0x14057b7ef767814f;
        return (state ^ state >> 29) >> (state >> 58);
    };
    bool same = true;
    for (int round = 0; round < 100000; ++round)
    {
        const uint64_t x = random(), y = random() | 1, low = random();
        const Wide product = multiply(x, y), other = portable::multiply(x, y);
        same &= product.low == other.low && product.high == other.high;
        same &= product.low == x * y;
        const uint64_t high = x % y;
        const Quotient quotient = divide({low, high}, y);
        const Wide long_division = portable::divide(high, low, y);
        same &= quotient.quotient == long_division.low && quotient.remainder == long_division.high;
        // The quotient times the divisor plus the remainder is the dividend.
        const Wide back = multiply(quotient.quotient, y);
        const uint64_t sum = back.low + quotient.remainder;
        same &= sum == low && back.high + (sum < back.low) == high;
    }
    check(same, "products and quotients of 128 bits");
}

void test_queries(const std::string &folder)
{
    const File file = read_file(folder + "/groups.rxt");
    const rxt::Recording recording = rxt::Recording::open(view(file));
    check(recording.lanes().size() == 2, "a recording with a separated lane");
    // An interrupted recorder can leave nothing but the configuration.
    const auto lanes = file.begin() + ptrdiff_t(recording.directory().pages[1].offset);
    const File start(file.begin(), lanes);
    check(!rxt::Recording::open(view(start)).is_complete(), "a recording without lanes");
    const rxt::AllForms all_forms = recording.forms();
    for (size_t position = 0; position < recording.lanes().size(); ++position)
    {
        const rxt::Lane &lane = recording.lanes()[position];
        const rxt::Forms &forms = all_forms.lane(position);
        const std::vector<rxt::Index> index = recording.index(lane);
        check(!lane.chunk_of(0) == lane.chunks.empty(), "the first instruction has a chunk");
        // The index and the chunks agree on every form.
        std::vector<uint64_t> executions(forms.size()), indexed(forms.size());
        for (size_t number = 0; number < lane.chunks.size(); ++number)
        {
            const rxt::Chunk chunk = recording.chunk(lane, number);
            const rxt::Index &group = index[number / rxt::index_group];
            check(lane.chunk_of(chunk.base()) == number, "the chunk of an instruction");
            for (const rxt::FormCount &count : chunk.form_counts())
            {
                executions[count.form] += count.executions;
                const rxt::Index::FormEntry *entry = group.find_form(count.form);
                check(entry && entry->chunks.contains(number % rxt::index_group),
                      "the index lists the chunk of a form");
            }
            // Running to a position gives the same registers as single steps.
            rxt::Replay stepped(chunk, forms, recording.config().architecture);
            rxt::Replay direct(chunk, forms, recording.config().architecture);
            rxt::Replay::Step step;
            const uint32_t middle = chunk.instructions() / 2;
            while (stepped.position() < middle && stepped.step(step))
                ;
            stepped.prepare();
            direct.run_to(middle);
            bool same = stepped.context() == direct.context();
            for (size_t cell = 0; cell < recording.config().architecture.cells; ++cell)
                same &= stepped.cell(cell) == direct.cell(cell);
            check(same, "registers in the middle of a chunk");
        }
        for (const rxt::Index &group : index)
            for (const rxt::Index::FormEntry &entry : group.forms)
                indexed[entry.form] += entry.executions;
        check(executions == indexed, "the index counts executions");
    }
    uint64_t instructions = 0;
    for (const rxt::Lane &lane : recording.lanes())
        instructions += lane.end->instructions;
    Progress progress;
    recording.verify(&progress);
    check(progress.done() == instructions, "steps of a check");
    Progress cancelled;
    cancelled.cancel();
    try
    {
        recording.verify(&cancelled);
        check(false, "a check can be cancelled");
    }
    catch (const Cancelled &)
    {
        check(!cancelled.done(), "a cancelled check goes on");
    }
}

// A recording that was made from an incomplete source.
void test_partial_knowledge(const std::string &folder)
{
    const File file = read_file(folder + "/partial.rxt");
    const rxt::Recording recording = rxt::Recording::open(view(file));
    const rxt::Lane &lane = recording.lanes().at(0);
    const rxt::AllForms all_forms = recording.forms();
    const rxt::Forms &forms = all_forms.lane(0);
    const rxt::Chunk chunk = recording.chunk(lane, 0);
    const rxt::Architecture &architecture = recording.config().architecture;
    rxt::Replay replay(chunk, forms, architecture);
    replay.run_to(chunk.instructions());
    check(replay.context() == rxt::unknown_context && forms[0].mode == rxt::unknown_mode,
          "a context and a mode that are not known");
    std::vector<std::pair<size_t, uint64_t>> known;
    for (size_t cell = 0; cell < architecture.cells; ++cell)
        if (const std::optional<uint64_t> value = replay.cell(cell))
            known.emplace_back(cell, *value);
    check(known == decltype(known){{0, 0x5004}, {1, 9}, {3, 6}},
          "an instruction makes a register known");
    std::vector<int> bytes;
    for (uint64_t address = 0x5ffa; address < 0x6002; ++address)
    {
        const std::optional<uint8_t> byte = replay.memory(address);
        bytes.push_back(byte ? *byte : -1);
    }
    check(bytes == std::vector<int>{0xff, 0x33, 0xff, 0x44, -1, 0x55, 0x22, -1},
          "a write without contents makes memory unknown");
}

// Lists of the bytes of a memory page.
void test_spans()
{
    using rxt::ByteSpan;
    const auto bits_of = [](const std::vector<ByteSpan> &spans)
    {
        rxt::PageBits bits{};
        for (const ByteSpan &span : spans)
            rxt::mark(bits, span.begin, span.end);
        return bits;
    };
    const std::vector<std::vector<ByteSpan>> lists{
        {}, {{0, 1}}, {{0, 4096}}, {{63, 65}, {127, 128}, {192, 256}, {300, 700}, {4095, 4096}}};
    rxt::SpanLists stored;
    for (const std::vector<ByteSpan> &spans : lists)
    {
        check(rxt::list_spans(bits_of(spans)) == spans, "the spans of a page");
        stored.push(spans);
    }
    // Every second byte, except in two places.
    rxt::PageBits many{};
    for (size_t at = 0; at < rxt::page_size; at += 2)
        if (at / 1000 != 1 && at / 100 != 30)
            rxt::mark(many, at, at + 1);
    const std::vector<ByteSpan> joined = rxt::list_spans(many);
    check(joined == std::vector<ByteSpan>{{0, 999}, {2000, 2999}, {3100, 4095}},
          "the spans of a page that is used all over");
    stored.push(joined);
    Output out;
    stored.encode(out);
    const std::vector<uint8_t> bytes = out.take();
    Cursor cursor({bytes.data(), bytes.size()});
    const rxt::SpanLists read = rxt::SpanLists::decode(cursor, stored.size());
    cursor.finish();
    for (size_t list = 0; list < stored.size(); ++list)
        check(std::equal(read.get(list).begin(), read.get(list).end(), stored.get(list).begin(),
                         stored.get(list).end()),
              "lists of spans are read as they were written");
    check(read.get(0).covers(many) && read.get(4).covers(many) && !read.get(3).covers(many),
          "a list without spans has every byte");
    check(read.get(0).meets(5, 6) && read.get(3).meets(700, 4096) && !read.get(3).meets(700, 4095),
          "a list has some of the bytes");
}

// The index tells which bytes a chunk has used, even if a recording is older.
void test_used_bytes(const std::string &folder)
{
    for (const char *name : {"memory.rxt", "x86_64.rxt"})
    {
        const File file = read_file(folder + "/" + name);
        const Store store(nullptr, view(file));
        const rxt::Index &index = store.lane(0).index[0];
        const auto used = store.used_bytes(0, 0);
        const bool has_lists = std::string(name) == "memory.rxt";
        size_t lists = 0;
        for (size_t page = 0; page < index.pages.size(); ++page)
        {
            const rxt::ChunkSet chunks = index.pages[page].reads | index.pages[page].changes;
            for (std::optional<size_t> chunk = chunks.next(0); chunk;
                 chunk = chunks.next(*chunk + 1))
                lists += used->get(page, *chunk).size() != 0;
            const rxt::ChunkSet some = used->select(page, chunks, 0, 1);
            check((some | chunks) == chunks && (has_lists || some == chunks),
                  "chunks that can have used a byte");
        }
        check(has_lists ? lists > 20 : !lists, "lists of used bytes");
    }
}

void test_chunk_sets()
{
    rxt::ChunkSet set;
    check(set.empty() && !set.next(0) && !set.previous(rxt::index_group), "an empty set");
    for (const size_t chunk : {3, 64, 200, 255})
        set.insert(chunk);
    check(set.size() == 4 && set.next(0) == 3u && set.next(4) == 64u && set.next(255) == 255u &&
              !set.next(256),
          "the next chunk of a set");
    check(set.previous(256) == 255u && set.previous(255) == 200u && set.previous(64) == 3u &&
              !set.previous(3) && !set.previous(0),
          "the previous chunk of a set");
    check(!set.rank(3) && set.rank(4) == 1 && set.rank(64) == 1 && set.rank(255) == 3,
          "the chunks of a set below another one");
}

// A lane that has only forms.
struct FamilyLane
{
    std::optional<rxt::Origin> origin;
    // The number of forms in each code page.
    std::vector<size_t> pages;
    // Added to the numbers of the forms in the first one.
    uint64_t mistake = 0;
};

// The forms differ in their bytes, accesses and registers. Several of them, also of
// different lanes, have the same address.
rxt::NewForm make_form(uint32_t lane, uint64_t number)
{
    rxt::NewForm form;
    form.address = 5 * lane + 7 * (number * 5 % 13);
    form.mode = uint8_t(number % 3);
    form.flow = rxt::Flow::jump;
    for (uint64_t at = 0; at < number % 5; ++at)
        form.bytes.push_back(uint8_t(lane + number + at));
    for (uint64_t at = 0; at < number % 4; ++at)
        form.accesses.push_back({at % 2 != 0, uint8_t(1 + (number + 9 * at) % 64)});
    for (uint64_t at = 0; at < (number + lane) % 6; ++at)
        form.cells.push_back(uint16_t((number + at) % 6));
    form.each_slot([&](const rxt::Slot &) { form.rules.emplace_back(); });
    return form;
}

bool is_equal(const rxt::Form &found, const rxt::NewForm &expected)
{
    return found.address == expected.address && found.mode == expected.mode &&
           found.flow == expected.flow && found.bytes == expected.bytes &&
           found.cells == expected.cells && found.rules.size() == expected.rules.size() &&
           std::equal(found.accesses.begin(), found.accesses.end(), expected.accesses.begin(),
                      expected.accesses.end(),
                      [](const rxt::AccessShape &left, const rxt::AccessShape &right)
                      { return left.write == right.write && left.size == right.size; });
}

File write_family(const std::vector<FamilyLane> &lanes)
{
    File bytes;
    rxt::Config config;
    for (const char *name : {"a", "b", "c", "d", "e", "f"})
        config.architecture.add(name, rxt::RegisterClass::scalar, 64);
    rxt::RecordingWriter file([&](Bytes part)
                              { bytes.insert(bytes.end(), part.begin(), part.end()); }, config);
    for (uint32_t number = 0; number < lanes.size(); ++number)
    {
        const FamilyLane &lane = lanes[number];
        rxt::PageBuilder head(rxt::PageKind::lane, number, 0);
        uint64_t next = 0;
        if (lane.origin)
        {
            Output fields;
            fields.varint(lane.origin->lane);
            fields.varint(lane.origin->instruction);
            fields.varint(lane.origin->forms);
            // The fields of a lane are its first stream.
            head.stream(1, std::move(fields));
            next = lane.origin->forms;
        }
        file.append(head);
        next += lane.mistake;
        for (const size_t count : lane.pages)
        {
            // The number of the first one goes into the page.
            std::vector<rxt::NewForm> forms;
            forms.resize(size_t(next));
            for (size_t at = 0; at < count; ++at)
                forms.push_back(make_form(number, next + at));
            file.append(rxt::encode_forms(number, forms, size_t(next)));
            next += count;
        }
    }
    file.finish();
    return bytes;
}

// Lanes that share the forms of their origins, which can have higher numbers.
void test_families()
{
    uint64_t state = 1;
    const auto below = [&state](uint64_t limit)
    {
        state = state * 0x5851f42d4c957f2d + 0x14057b7ef767814f;
        return (state >> 33) % limit;
    };
    for (int round = 0; round < 200; ++round)
    {
        const std::string name = "family " + std::to_string(round);
        std::vector<FamilyLane> lanes(size_t(1 + below(12)));
        // For each form the lane that has defined it.
        std::vector<std::vector<uint32_t>> expected(lanes.size());
        std::vector<uint32_t> order;
        for (uint32_t number = 0; number < lanes.size(); ++number)
            order.insert(order.begin() + ptrdiff_t(below(order.size() + 1)), number);
        for (size_t at = 0; at < order.size(); ++at)
        {
            FamilyLane &lane = lanes[order[at]];
            std::vector<uint32_t> &forms = expected[order[at]];
            if (at && below(5))
            {
                const uint32_t origin = order[size_t(below(at))];
                const uint64_t count = below(expected[origin].size() + 1);
                lane.origin = rxt::Origin{origin, 0, count};
                forms.assign(expected[origin].begin(), expected[origin].begin() + ptrdiff_t(count));
            }
            for (uint64_t pages = below(4); pages--;)
                lane.pages.push_back(size_t(below(20)));
            for (const size_t count : lane.pages)
                forms.insert(forms.end(), count, order[at]);
        }
        const File file = write_family(lanes);
        const rxt::Recording recording = rxt::Recording::open(view(file));
        const rxt::AllForms built = recording.forms();
        rxt::AllForms copy(0);
        // They stay where they are when their owner moves.
        rxt::AllForms source = recording.forms();
        copy = std::move(source);
        for (const rxt::AllForms *all : {&built, static_cast<const rxt::AllForms *>(&copy)})
            for (size_t number = 0; number < lanes.size(); ++number)
            {
                const rxt::Forms &forms = all->lane(number);
                bool is_same = forms.size() == expected[number].size();
                size_t at = 0;
                for (const rxt::Form &form : forms)
                {
                    is_same = is_same && at < expected[number].size() &&
                              is_equal(form, make_form(expected[number][at], at)) &&
                              &forms[at] == &form;
                    ++at;
                }
                check(is_same && at == expected[number].size(),
                      name + ", lane " + std::to_string(number));

                const uint64_t first = below(150), last = first + below(40);
                std::vector<size_t> found, wanted;
                forms.each_at(first, last,
                              [&](size_t place, const rxt::Form &form)
                              {
                                  is_same = is_same && &forms[place] == &form;
                                  found.push_back(place);
                              });
                std::sort(found.begin(), found.end());
                for (size_t place = 0; place < forms.size(); ++place)
                    if (forms[place].address >= first && forms[place].address <= last)
                        wanted.push_back(place);
                check(is_same && found == wanted,
                      name + ", addresses of lane " + std::to_string(number));
            }
    }

    const auto fails = [](const std::vector<FamilyLane> &lanes)
    {
        const File file = write_family(lanes);
        try
        {
            rxt::Recording::open(view(file)).forms();
        }
        catch (const FormatError &)
        {
            return true;
        }
        return false;
    };
    const auto from = [](uint32_t lane, uint64_t forms) { return rxt::Origin{lane, 0, forms}; };
    check(!fails({{{}, {3}}, {from(0, 3), {1}}}), "a lane with an origin");
    check(fails({{from(0, 0), {3}}}), "a lane that is its own origin");
    check(fails({{{}, {3}}, {from(2, 0), {}}, {from(3, 0), {}}, {from(1, 0), {}}}),
          "lanes that are origins of each other");
    check(fails({{{}, {3}}, {from(7, 0), {}}}), "an origin that does not exist");
    check(fails({{{}, {3}}, {from(0, 4), {}}}), "an origin with too few forms");
    check(fails({{{}, {3}, 1}}), "forms that do not start at zero");
    check(fails({{{}, {3}}, {from(0, 2), {1}, 1}}), "forms that do not follow the origin");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: %s FOLDER\n", argv[0]);
        return 2;
    }
    test_digest();
    test_integers();
    test_text();
    test_wide_numbers();
    test_chunk_sets();
    test_spans();
    test_families();
    test_used_bytes(argv[1]);
    test_queries(argv[1]);
    test_partial_knowledge(argv[1]);
    test_vectors(argv[1]);
    return failures ? 1 : 0;
}
