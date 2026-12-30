// Texts that a recording shows. Some programs use known texts in typical ways.
// Others do it at random and know what their memory has, and every text that is
// found must have been there.
#include "trace/rxt/writer.hpp"
#include "trace/text_uses.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <map>
#include <string>

using namespace chernobog::trace;
using Edge = Text::Edge;

namespace
{
std::atomic<int> failures{0};

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    // The first ones tell enough.
    if (++failures <= 50)
        std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    return false;
}

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t mixed = (state ^ state >> 30) * 0xbf58476d1ce4e5b9;
        mixed = (mixed ^ mixed >> 27) * 0x94d049bb133111eb;
        return mixed ^ mixed >> 31;
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
};

constexpr uint64_t code = 0x401000, data = 0x7fff00010000;

// A program that only uses memory, one access after the other.
class Program
{
  public:
    explicit Program(uint32_t chunk_instructions, unsigned lanes = 1)
        : file_([this](Bytes bytes)
                { memory_->insert(memory_->end(), bytes.begin(), bytes.end()); },
                config(chunk_instructions))
    {
        for (unsigned lane = 0; lane < lanes; ++lane)
            lanes_.push_back(std::make_unique<rxt::LaneWriter>(file_, "", lane + 1));
    }

    // The next accesses belong to one instruction at this offset.
    void at(uint64_t offset) { offset_ = offset; }
    void in(size_t lane) { lane_ = lane; }

    // A use of any size by one instruction.
    void use(bool is_write, uint64_t address, const std::string &bytes)
    {
        for (size_t done = 0; done < bytes.size(); done += 8)
        {
            const size_t size = std::min<size_t>(8, bytes.size() - done);
            uint64_t value = 0;
            for (size_t at = 0; at < size; ++at)
                value |= uint64_t(uint8_t(bytes[done + at])) << (8 * at);
            lane().access(is_write, address + done, unsigned(size), value);
        }
        step();
    }
    // One instruction for each part.
    void use_parts(bool is_write, uint64_t address, const std::string &bytes, size_t size)
    {
        for (size_t at = 0; at < bytes.size(); at += size)
            use(is_write, address + at, bytes.substr(at, size));
    }
    void read(uint64_t address, const std::string &bytes, size_t size = 1)
    {
        use_parts(false, address, bytes, size);
    }
    void write(uint64_t address, const std::string &bytes, size_t size = 1)
    {
        use_parts(true, address, bytes, size);
    }
    void wait(int count = 40)
    {
        for (; count; --count)
            step();
    }
    void step()
    {
        const uint8_t bytes[] = {0x90};
        lane().instruction(lane().site(code + offset_, 0, {bytes, 1}));
    }
    rxt::LaneWriter &lane() { return *lanes_[lane_]; }

    const Store &finish()
    {
        for (const auto &lane : lanes_)
            lane->finish(rxt::EndReason::completed, "");
        file_.finish();
        store_ = std::make_unique<Store>(memory_, Bytes(memory_->data(), memory_->size()));
        store_->verify();
        return *store_;
    }

  private:
    static rxt::Config config(uint32_t chunk_instructions)
    {
        using rxt::Capability;
        rxt::Config config;
        config.architecture.isa = rxt::Isa::x86_64;
        for (const Capability capability :
             {Capability::instruction_bytes, Capability::reads, Capability::writes,
              Capability::external_writes, Capability::transitions})
            config.capabilities |= uint64_t(capability);
        config.chunk_instructions = chunk_instructions;
        return config;
    }

    std::shared_ptr<std::vector<uint8_t>> memory_ = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file_;
    std::vector<std::unique_ptr<rxt::LaneWriter>> lanes_;
    std::unique_ptr<Store> store_;
    size_t lane_ = 0;
    uint64_t offset_ = 0;
};

// ---- What counts as a text ----

std::string wide(const std::u16string &text, bool is_big_endian = false)
{
    std::string bytes;
    for (const char16_t unit : text)
    {
        const char low = char(unit & 0xff), high = char(unit >> 8);
        bytes += is_big_endian ? high : low;
        bytes += is_big_endian ? low : high;
    }
    return bytes;
}

TextLook look(TextEncoding encoding, const std::string &bytes)
{
    return look_at(encoding, reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
}

unsigned first_size(TextEncoding encoding, const std::string &bytes)
{
    return read_character(encoding, reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size())
        .size;
}

void test_rules()
{
    const auto utf8 = TextEncoding::utf8;
    const auto little = TextEncoding::utf16_le, big = TextEncoding::utf16_be;
    check(first_size(utf8, "a") == 1 && first_size(utf8, "\t") == 1, "ASCII characters");
    check(!first_size(utf8, "\x01") && !first_size(utf8, "\x7f") && !first_size(utf8, ""),
          "control characters");
    check(first_size(utf8, u8"\u00e4") == 2 && first_size(utf8, u8"\u4e2d") == 3 &&
              first_size(utf8, u8"\U0001f600") == 4,
          "longer characters");
    check(!first_size(utf8, "\xc3") && !first_size(utf8, "\xc3(") &&
              !first_size(utf8, "\xc0\xaf") && !first_size(utf8, "\xe0\x80\xaf") &&
              !first_size(utf8, "\xed\xa0\x80") && !first_size(utf8, "\xf4\x90\x80\x80") &&
              !first_size(utf8, "\xbf"),
          "sequences that are no characters");
    check(first_size(little, wide(u"\u00e4")) == 2 && first_size(big, wide(u"\u00e4", true)) == 2 &&
              first_size(little, wide(u"\U0001f600")) == 4,
          "characters of UTF-16");
    check(!first_size(little, wide(u"\U0001f600").substr(0, 2)) &&
              !first_size(little, wide(u"\U0001f600").substr(2)) && !first_size(little, "a"),
          "halves of characters of UTF-16");

    check(look(utf8, "hello").characters == 5 && look(utf8, "hello").is_plausible, "a word");
    check(look(utf8, u8"\u0433\u043e\u0440\u043e\u0434 1").is_plausible, "a script with digits");
    check(!look(utf8, u8"a\u0433\u4e2d\u05d0").is_plausible, "a mixture of scripts");
    check(!look(utf8, "$%&(=!").is_plausible, "only signs");
    check(!look(little, "hello wo").is_plausible, "ASCII text by twos");
    check(look(little, wide(u"\u6587\u4ef6\u4e0d\u5b58\u5728")).is_plausible, "a Chinese text");
    check(!look(little, wide(u"\u6587\u6588\u658a\u658b\u6590")).is_plausible, "a table");
    check(!look(little, wide(u"\u0156A\u0158B\u0159C\u015bD\u015cE\u015eF")).is_plausible,
          "a table of pairs");
    check(look(little, wide(u"\u4e0a\u4e0b\u6587\u83dc\u5355")).is_plausible &&
              look(little, wide(u"\u304b\u304c\u307f\u3065\u3064")).is_plausible,
          "characters that are next to each other in all of them");
    check(!look(little, wide(u"\u3061\u3062\u3063\u3064\u3066\u3061")).is_plausible,
          "a hexadecimal number that looks like kana");
    check(!look(little, wide(u"\u54d3\u5579\u54d5\u54d6\u54d7\u54d8\u534a")).is_plausible &&
              !look(little, wide(u"\u6587\u4ef6\u4af2\u5b58")).is_plausible,
          "numbers that look like Chinese characters");
    check(look(little, wide(u"\u00fcber")).is_plausible &&
              !look(little, wide(u"\u00fc\u00c7a\u00d1")).is_plausible,
          "accents and small numbers");
    std::string text;
    for (const TextEncoding encoding : {utf8, little, big})
        check(find_encoding(name_of(encoding)) == encoding, "the names of encodings");
    const std::string bytes = wide(u"\u00e4\U0001f600", true);
    check(to_utf8(big, reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size()) ==
              u8"\u00e4\U0001f600",
          "conversion to UTF-8");
}

// ---- Known programs ----

std::string describe(const Texts &texts, const Text &text)
{
    const auto edge = [](Edge edge) { return "0x?"[size_t(edge)]; };
    std::string line = std::to_string(text.address - data) + " " + name_of(text.encoding) + " '" +
                       texts.read(text) + "' " + edge(text.begin) + edge(text.end) + " ";
    line += text.is_read ? "r" : "-";
    line += text.is_written ? text.is_from_outside ? "o" : "w" : "-";
    return line + " " + std::to_string(text.first) + ".." + std::to_string(text.last);
}

void expect(const std::string &description, const std::function<void(Program &)> &run,
            const std::vector<std::string> &wanted)
{
    for (const uint32_t chunk : {100000u, 7u})
    {
        Program program(chunk);
        run(program);
        const Store &store = program.finish();
        const Texts &texts = store.texts();
        std::vector<std::string> found;
        for (const Text &text : texts.list())
            found.push_back(describe(texts, text));
        if (check(found == wanted, description + ", chunks of " + std::to_string(chunk)))
            continue;
        for (const std::string &line : found)
            std::fprintf(stderr, "  found  %s\n", line.c_str());
        for (const std::string &line : wanted)
            std::fprintf(stderr, "  wanted %s\n", line.c_str());
    }
}

void test_known()
{
    using namespace std::string_literals;
    expect("a loop over a text", [](Program &program) { program.read(data, "hello\0"s); },
           {"0 utf-8 'hello' ?0 r- 4..4"});
    expect("a text of which only a part is read", [](Program &program)
           { program.read(data, "hello world"); }, {"0 utf-8 'hello world' ?? r- 10..10"});
    expect("too few characters", [](Program &program) { program.read(data, "abc\0open"s); }, {});
    expect("several texts at once", [](Program &program)
           { program.read(data, "\x01\x02one two\0three four\0\xff\x01"s, 32); },
           {"2 utf-8 'one two' x0 r- 0..0", "10 utf-8 'three four' 00 r- 0..0"});
    expect("a text that is written and read",
           [](Program &program)
           {
               program.write(data, "hello\0"s);
               program.wait();
               program.read(data, "hello\0"s, 6);
           },
           {"0 utf-8 'hello' ?0 rw 5..46"});
    expect("a copy in any order",
           [](Program &program)
           {
               const std::string first(64, 'x'), second = "/usr/lib/one:/usr/lib/two\0"s;
               program.write(data, first + "\0"s, 65);
               program.wait();
               program.use(true, data, second.substr(0, 16));
               program.use(true, data + 10, second.substr(10));
           },
           {"0 utf-8 '" + std::string(64, 'x') + "' ?0 -w 0..0",
            "0 utf-8 '/usr/lib/one:/usr/lib/two' ?0 -w 42..42"});
    expect("another text at the same place",
           [](Program &program)
           {
               program.write(data, "first text\0"s);
               program.wait();
               program.write(data, "second\0"s);
               program.wait();
               program.read(data, "second\0"s);
           },
           {"0 utf-8 'first text' ?0 -w 10..10", "0 utf-8 'second' ?0 rw 57..103"});
    expect("a text that goes on",
           [](Program &program)
           {
               program.write(data, "one, \0"s);
               program.wait();
               program.write(data + 5, "two\0"s);
           },
           {"0 utf-8 'one, ' ?0 -w 5..5", "0 utf-8 'one, two' ?0 -w 49..49"});
    // The shorter one is there when the longer one ends, and not before.
    expect("a text that is divided",
           [](Program &program)
           {
               program.write(data, "first:second\0"s, 13);
               program.wait();
               program.read(data, "first:"s);
               program.use(true, data + 5, "\0"s);
               program.wait();
               program.read(data, "first\0"s);
           },
           {"0 utf-8 'first:second' ?0 -w 0..46", "0 utf-8 'first' ?0 rw 47..92"});
    expect("a text that is decrypted where it is",
           [](Program &program)
           {
               const std::string text = "secret message\0"s;
               for (size_t at = 0; at < text.size(); ++at)
               {
                   program.read(data + at, std::string(1, char(text[at] ^ 0x15)));
                   program.write(data + at, std::string(1, text[at]));
               }
           },
           {"0 utf-8 'secret message' ?0 -w 27..27"});
    expect("contents from outside",
           [](Program &program)
           {
               program.step();
               const std::string text = "from a file\n";
               program.lane().memory(data,
                                     {reinterpret_cast<const uint8_t *>(text.data()), text.size()});
               program.step();
               program.read(data, "from");
           },
           {"0 utf-8 'from a file\n' ?? -o 1..5"});
    for (const bool is_read : {true, false})
        expect("contents from outside behind the last instruction",
               [&](Program &program)
               {
                   const std::string text = "from a file\n";
                   const Bytes bytes{reinterpret_cast<const uint8_t *>(text.data()), text.size()};
                   program.lane().memory(data, bytes);
                   program.wait(6);
                   if (is_read)
                       program.read(data, "f");
                   // Nobody sees this text, or that it is still the same.
                   program.lane().memory(data, bytes);
                   program.lane().memory(data + 100, bytes);
               },
               {is_read ? "0 utf-8 'from a file\n' ?? -o 0..6"
                        : "0 utf-8 'from a file\n' ?? -o 0..5"});
    expect("contents from outside that are read at once and replaced",
           [](Program &program)
           {
               for (const std::string &text : {"one text\0"s, "another \0"s})
               {
                   program.step();
                   program.lane().memory(
                       data, {reinterpret_cast<const uint8_t *>(text.data()), text.size()});
                   program.read(data, text);
               }
           },
           {"0 utf-8 'one text' ?0 ro 1..8", "0 utf-8 'another ' ?0 ro 11..18"});
    expect("wide texts",
           [](Program &program)
           {
               program.read(data, wide(u"Hello\0"s), 2);
               program.read(data + 100, wide(u"\u0433\u043e\u0440\u043e\u0434\0"s), 2);
               program.read(data + 200, wide(u"Hello\0"s, true), 2);
               program.read(data + 300, wide(u"wide text\0"s), 32);
           },
           {"0 utf-16le 'Hello' ?0 r- 4..4",
            u8"100 utf-16le '\u0433\u043e\u0440\u043e\u0434' ?0 r- 10..10",
            "200 utf-16be 'Hello' ?0 r- 16..16", "300 utf-16le 'wide text' ?0 r- 18..18"});
    expect("numbers that look like texts",
           [](Program &program)
           {
               // Values of a table with two bytes each.
               for (int number = 0; number < 20; ++number)
                   program.write(data + 2 * uint64_t(number), {char('A' + number), '1'}, 2);
               // An address near memory that is used, and one that is not.
               program.use(false, 0x414243444000, "\x01");
               program.use(true, data + 0x100, "FEDCBA\0\0"s);
               program.use(true, data + 0x200, "UTSRQP\0\0"s);
           },
           {"512 utf-8 'UTSRQP' ?0 -w 22..22"});
    expect("a gap",
           [](Program &program)
           {
               program.read(data, "one t");
               program.lane().gap(5);
               program.read(data + 5, "wo three\0"s);
           },
           {"5 utf-8 'wo three' ?0 r- 12..12"});
    expect("unknown changes",
           [](Program &program)
           {
               program.write(data, "one two\0"s);
               program.wait();
               program.lane().memory_unknown(data + 3, 2);
               program.read(data, "one fwo\0"s);
           },
           {"0 utf-8 'one two' ?0 -w 7..7", "0 utf-8 'one fwo' ?0 r- 52..54"});
}

void test_uses()
{
    using namespace std::string_literals;
    for (const uint32_t chunk : {100000u, 7u})
    {
        Program program(chunk);
        // One instruction writes a text (0..9), and another one reads it (50..59). The
        // text is replaced (100..104), and the new one is read, too (145..149).
        program.at(0x10);
        program.write(data, "some text\0"s);
        program.wait();
        program.at(0x20);
        program.read(data, "some text\0"s, 1);
        program.wait();
        program.at(0x10);
        program.write(data, "same\0"s);
        program.wait();
        program.at(0x20);
        program.read(data, "same\0"s);
        const Store &store = program.finish();
        const auto expect_uses = [&](const std::string &wanted, const TextChoice &choice)
        {
            const std::shared_ptr<const TextUses> uses = store.text_uses(choice);
            std::string found;
            for (size_t number = 0; number < store.texts().list().size(); ++number)
            {
                const std::optional<uint64_t> event = uses->event(number);
                found += (number ? ", " : "") + store.texts().read(store.texts().list()[number]) +
                         " " + (event ? std::to_string(*event) : "-");
            }
            check(found == wanted, "uses in chunks of " + std::to_string(chunk) + ": " + found +
                                       " instead of " + wanted);
        };
        TextChoice choice;
        // Texts are there when their zeros are.
        expect_uses("some text 9, same 104", choice);
        choice.filter.addresses = {{code + 0x10, code + 0x10}};
        expect_uses("some text 9, same 104", choice);
        choice.filter.end = 5;
        expect_uses("some text 4, same -", choice);
        choice.filter = {};
        choice.filter.addresses = {{code + 0x20, code + 0x20}};
        expect_uses("some text 50, same 145", choice);
        choice.filter = {};
        choice.parts.emplace().add(0, 1, {10, 50});
        expect_uses("some text -, same -", choice);
        choice.parts->add(0, 1, {55, 57});
        choice.parts->add(0, 1, {80, 103});
        // The last one before the zero, and the first character stays the same.
        expect_uses("some text 55, same 102", choice);
        choice.filter.addresses = {{code + 0x10, code + 0x10}};
        expect_uses("some text 100, same 102", choice);
        choice.parts.emplace();
        expect_uses("some text -, same -", choice);
    }
}

void test_uses_from_outside()
{
    for (const uint32_t chunk : {100000u, 3u})
    {
        Program program(chunk);
        const std::string text = "from a file";
        program.wait(6);
        program.lane().memory(data, {reinterpret_cast<const uint8_t *>(text.data()), text.size()});
        program.wait(2);
        program.at(0x20);
        program.read(data, "from");
        const Store &store = program.finish();
        const auto event_for = [&](EventRange range)
        {
            TextChoice choice;
            choice.parts.emplace().add(0, 1, range);
            return store.text_uses(choice)->event(0).value_or(~uint64_t(0));
        };
        check(store.texts().list().size() == 1 && event_for({0, 6}) == ~uint64_t(0) &&
                  event_for({6, 7}) == 6 && event_for({7, 8}) == ~uint64_t(0) &&
                  event_for({7, 20}) == 8,
              "who used contents from outside");
    }
}

void test_ranges()
{
    const auto text_of = [](const std::vector<EventRange> &ranges)
    {
        std::string text;
        for (const EventRange &range : ranges)
            text += std::to_string(range.begin) + "-" + std::to_string(range.end) + " ";
        return text;
    };
    ContextRanges ranges;
    for (const EventRange &range : std::vector<EventRange>{
             {50, 60}, {10, 20}, {30, 40}, {20, 25}, {55, 70}, {5, 5}, {35, 36}, {90, 91}})
        ranges.add(1, 7, range);
    check(text_of(ranges.within(1, 7, {0, 100})) == "10-25 30-40 50-70 90-91 ", "joined ranges");
    ranges.add(1, 7, {24, 51});
    check(text_of(ranges.within(1, 7, {0, 100})) == "10-70 90-91 ", "a range over others");
    check(text_of(ranges.within(1, 7, {15, 90})) == "15-70 ", "a part of the ranges");
    check(ranges.within(1, 8, {0, 100}).empty() && ranges.within(0, 7, {0, 100}).empty(),
          "ranges of others");
    check(ranges.meets(1, {69, 90}) && !ranges.meets(1, {70, 90}) && !ranges.meets(2, {0, 100}),
          "whether there are ranges");
}

// ---- Random programs ----

// A use of memory, by the number of its instruction in its lane.
struct Use
{
    uint64_t instruction;
    bool is_write;
    uint64_t address;
    std::string bytes;
};
struct Planted
{
    uint64_t address;
    std::string text;
    bool is_read;
};

// Uses texts in one of several ways between other numbers.
class RandomProgram
{
  public:
    RandomProgram(Program &program, size_t lane, uint64_t seed)
        : program_(program), lane_(lane), random_{seed}
    {
    }

    void step()
    {
        program_.in(lane_);
        const uint64_t address = data + 0x10000 * lane_ + 0x100 * random_.below(slots);
        switch (random_.below(8))
        {
        case 0:
        case 1:
        case 2:
            use_text(address);
            break;
        case 3:
            // A number over whatever is there.
            use(true, address + random_.below(0x80), number(1 + random_.below(8)));
            break;
        case 4:
            use_part(address);
            break;
        default:
            for (uint64_t count = random_.below(20); count; --count)
                advance();
            break;
        }
    }

    // The number of instructions.
    uint64_t time() const { return time_; }
    const std::vector<Use> &uses() const { return uses_; }
    const std::vector<Planted> &planted() const { return planted_; }

  private:
    static constexpr uint64_t slots = 24;

    std::string number(uint64_t size)
    {
        std::string bytes;
        for (; size; --size)
            bytes += char(random_.below(3) ? random_.next() : 0);
        return bytes;
    }
    std::string make_text()
    {
        static const char letters[] = "etaoin shrdluETAOIN0123456789/._%";
        for (;;)
        {
            std::string text = "T";
            for (uint64_t count = 3 + random_.below(random_.below(4) ? 20 : 90); count; --count)
                text += letters[random_.below(sizeof letters - 1)];
            if (look(TextEncoding::utf8, text).is_plausible)
                return text;
        }
    }

    void advance()
    {
        program_.at(random_.below(64));
        program_.step();
        ++time_;
    }
    void use(bool is_write, uint64_t address, const std::string &bytes)
    {
        program_.at(64 + random_.below(64));
        program_.use(is_write, address, bytes);
        uses_.push_back({time_++, is_write, address, bytes});
        if (is_write)
            for (size_t at = 0; at < bytes.size(); ++at)
                memory_[address + at] = bytes[at];
    }
    // Uses all bytes with a random size, sometimes some of them twice.
    void use_all(bool is_write, uint64_t address, const std::string &bytes)
    {
        // Some texts look like numbers when they are only used by twos.
        size_t size = size_t(1) << random_.below(6);
        size += size == 2 &&
                (bytes.size() < 10 ||
                 do_ascend(TextEncoding::utf8, reinterpret_cast<const uint8_t *>(bytes.data()),
                           bytes.size() - 1));
        std::vector<size_t> parts;
        for (size_t at = 0; at < bytes.size(); at += size)
            parts.push_back(at + size <= bytes.size() || bytes.size() < size ? at
                                                                             : bytes.size() - size);
        if (!random_.below(3))
            std::reverse(parts.begin(), parts.end());
        for (const size_t at : parts)
        {
            use(is_write, address + at, bytes.substr(at, size));
            for (uint64_t count = random_.below(3); count; --count)
                advance();
        }
    }
    void use_text(uint64_t address)
    {
        const std::string text = make_text();
        // Nothing else is a part of it.
        use(true, address - 1, std::string(1, '\0'));
        use_all(true, address, text + '\0');
        const bool is_read = random_.below(2);
        if (is_read)
            use_all(false, address, text + '\0');
        // It stays for some time.
        for (int count = is_read ? 0 : 40; count; --count)
            advance();
        planted_.push_back({address, text, is_read});
    }
    void use_part(uint64_t address)
    {
        const uint64_t begin = address + random_.below(8), size = 1 + random_.below(24);
        std::string bytes;
        for (uint64_t at = begin; memory_.count(at) && bytes.size() < size; ++at)
            bytes += memory_[at];
        if (!bytes.empty())
            use(false, begin, bytes);
    }

    Program &program_;
    const size_t lane_;
    Random random_;
    uint64_t time_ = 0;
    std::map<uint64_t, char> memory_;
    std::vector<Use> uses_;
    std::vector<Planted> planted_;
};

// Whether the first event used memory that had the characters then, and ended them like
// the text at that time or later. If the text claims to end, no other character followed
// them at that event.
bool was_there(const std::vector<Use> &uses, const Text &text, const std::string &bytes,
               uint64_t first)
{
    // What the program knows about the bytes and the one behind them.
    std::vector<int> memory(bytes.size() + 1, -1);
    const auto fits = [&]
    {
        for (size_t at = 0; at < bytes.size(); ++at)
            if (memory[at] != uint8_t(bytes[at]))
                return false;
        return true;
    };
    bool was_first = false;
    for (const Use &use : uses)
    {
        for (size_t at = 0; at < use.bytes.size(); ++at)
            if (use.address + at - text.address < memory.size())
                memory[size_t(use.address + at - text.address)] = uint8_t(use.bytes[at]);
        const bool goes_on =
            text.end != Edge::unknown && memory.back() >= 0x20 && memory.back() < 0x7f;
        was_first |= use.instruction == first && use.address <= text.address + bytes.size() &&
                     use.address + use.bytes.size() > text.address && fits() && !goes_on;
        if (was_first && fits() && (text.end != Edge::zero || !memory.back()))
            return true;
    }
    return false;
}

// All facts about a text.
using Key = std::tuple<uint64_t, std::string, bool, bool, bool, Edge, Edge, uint64_t, uint64_t>;
std::string describe(const Key &key)
{
    const auto &[address, bytes, is_read, is_written, is_outside, begin, end, first, last] = key;
    return " '" + bytes + "' at " + std::to_string(address - data) + " " + std::to_string(is_read) +
           std::to_string(is_written) + std::to_string(is_outside) + " " +
           std::to_string(int(begin)) + std::to_string(int(end)) + " " + std::to_string(first) +
           ".." + std::to_string(last);
}

// Chunks that are read on their own can know less about the memory around a text,
// so that they have more parts of texts, and more uses that can belong to a text. When
// they do not know that its zero was there before it was written again, the text begins
// later, and never earlier.
void check_same(const std::vector<Key> &keys, const std::vector<Key> &wanted,
                const std::string &what)
{
    using Place = std::pair<uint64_t, std::string>;
    const auto place_of = [](const Key &key) { return Place{std::get<0>(key), std::get<1>(key)}; };
    const auto is_whole = [](const Key &key)
    { return std::get<5>(key) != Edge::unknown && std::get<6>(key) != Edge::unknown; };
    std::map<Place, Key> missing;
    for (const Key &key : wanted)
        missing.emplace(place_of(key), key);
    for (const Key &key : keys)
    {
        const auto known = missing.find(place_of(key));
        if (known == missing.end())
        {
            check(!is_whole(key), what + " has" + describe(key));
            continue;
        }
        const Key other = known->second;
        missing.erase(known);
        const auto facts_of = [](const Key &one)
        {
            return std::make_tuple(std::get<3>(one), std::get<4>(one), std::get<5>(one),
                                   std::get<6>(one));
        };
        check(!is_whole(key) || facts_of(key) == facts_of(other),
              what + " has" + describe(key) + " instead of" + describe(other));
        check(std::get<6>(key) == Edge::unknown || std::get<7>(key) >= std::get<7>(other),
              what + " has" + describe(key) + " too early for" + describe(other));
    }
    for (const auto &[place, key] : missing)
        check(!is_whole(key), what + " does not have" + describe(key));
}

void test_random(uint64_t seed)
{
    std::vector<Key> wanted;
    for (const uint32_t chunk : {100000u, 500u, 13u})
    {
        const std::string name =
            "seed " + std::to_string(seed) + ", chunks of " + std::to_string(chunk);
        constexpr size_t lanes = 2;
        Program program(chunk, lanes);
        std::vector<RandomProgram> models;
        for (size_t lane = 0; lane < lanes; ++lane)
            models.emplace_back(program, lane, seed * lanes + lane);
        Random random{seed};
        // Texts are followed for so many instructions behind a chunk.
        while (std::max(models[0].time(), models[1].time()) <
               TextFinder::recent / TextFinder::step - 1000)
            models[random.below(lanes)].step();
        const Store &store = program.finish();
        const Texts &texts = store.texts();
        check(!texts.is_limited(), name + ": too many texts");

        std::map<std::pair<uint64_t, std::string>, const Text *> found;
        std::vector<Key> keys;
        for (const Text &text : texts.list())
        {
            const std::string bytes = texts.bytes(text).text();
            const std::string what = name + ": '" + bytes + "' at " + std::to_string(text.address);
            check(found.emplace(std::make_pair(text.address, bytes), &text).second,
                  what + " twice");
            const uint32_t lane = uint32_t((text.address - data) / 0x10000);
            const uint64_t first = store.instruction_of(text.first);
            const uint64_t last = store.instruction_of(text.last);
            check(store.execution(text.first).lane == lane &&
                      store.execution(text.last).lane == lane,
                  what + " in another lane");
            check(first <= last, what + " ends before it begins");
            check(was_there(models[lane].uses(), text, bytes, first), what + " was not there");
            keys.emplace_back(text.address, bytes, text.is_read, text.is_written,
                              text.is_from_outside, text.begin, text.end, first, last);
        }
        for (const RandomProgram &model : models)
            for (const Planted &planted : model.planted())
            {
                const auto text = found.find({planted.address, planted.text});
                check(text != found.end() &&
                          (planted.is_read ? text->second->is_read : text->second->is_written) &&
                          text->second->is_complete() && text->second->begin == Edge::zero,
                      name + ": '" + planted.text + "' at " + std::to_string(planted.address) +
                          (text == found.end() ? " is missing"
                                               : " is wrong: " + describe(texts, *text->second)));
            }

        // The size of the chunks makes no difference.
        std::sort(keys.begin(), keys.end());
        if (wanted.empty())
            wanted = keys;
        check_same(keys, wanted, name);
    }
}
} // namespace

int main(int argc, char **argv)
{
    test_rules();
    test_ranges();
    test_known();
    test_uses();
    test_uses_from_outside();
    const uint64_t first = argc == 3 ? std::stoull(argv[1]) : 1;
    const uint64_t count = argc == 3 ? std::stoull(argv[2]) : 8;
    for (uint64_t seed = first; seed < first + count; ++seed)
        test_random(seed);
    if (!failures)
        std::puts("trace text tests passed");
    return failures ? 1 : 0;
}
