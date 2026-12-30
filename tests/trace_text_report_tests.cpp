// Texts as scripts and windows see them: rows, their places in a database, the
// function that used them, and other recordings of the same program. The recordings
// are strings.rxt and strings-other.rxt of the fixtures. They are written again
// with --write DIRECTORY.
#include "trace/json.hpp"
#include "trace/requests.hpp"
#include "trace/rxt/writer.hpp"

#include <cstdio>
#include <fstream>

using namespace chernobog::trace;
namespace fs = std::filesystem;

namespace
{
int failures = 0;

void check_text(const std::string &found, const std::string &wanted, const std::string &description)
{
    if (found == wanted)
        return;
    std::fprintf(stderr, "FAIL: %s\n  found  %s\n  wanted %s\n", description.c_str(), found.c_str(),
                 wanted.c_str());
    ++failures;
}

// ---- The recordings ----

constexpr uint64_t heap = 0x7f0000100000, stack = 0x7ffe1000;

enum Cell : uint16_t
{
    rax,
    rsp
};

// It decodes a text of its data twice and uses it, reads a text that the system
// has put on the heap, and looks at a part of one on the stack.
class TextProgram
{
  public:
    struct Input
    {
        // Where the program is loaded.
        uint64_t base;
        std::string first, second;
        bool uses_heap;
    };
    TextProgram(rxt::RecordingWriter &file, const Input &input)
        : lane_(file, "", 7), input_(input), base_(input.base)
    {
        Output process;
        process.varint(7);
        process.varint(1);
        lane_.system_event(rxt::system_code::process, std::move(process));
        Output module;
        for (const uint64_t field : {uint64_t(0), base_, uint64_t(0x4000), uint64_t(0), uint64_t(1),
                                     uint64_t(rxt::ImageFormat::elf)})
            module.varint(field);
        module.data({});
        const std::vector<uint8_t> digest(32, 0x11);
        module.data({digest.data(), digest.size()});
        module.text("/bin/first");
        lane_.system_event(rxt::system_code::loaded, std::move(module));
        Output mapped;
        // Readable and writable, without a file.
        for (const uint64_t field : {heap, uint64_t(0x1000), uint64_t(3), uint64_t(0)})
            mapped.varint(field);
        mapped.text("[heap]");
        lane_.system_event(rxt::system_code::mapped, std::move(mapped));
    }

    void run()
    {
        lane_.change(rsp, stack);
        step(0x1000);
        decode(0x1001, input_.first);
        call(0x1006, 0x1200);
        read(0x1200, base_ + 0x2000, input_.first);
        back(0x1210);
        if (input_.uses_heap)
        {
            const std::string text("G\0r\0\xfc\0n\0e\0 \0T\0i\0n\0t\0e\0\0\0", 24);
            put(heap + 0x10, text);
            read(0x100b, heap + 0x10, text);
            put(heap + 0x10, std::string(24, '\0'));
        }
        decode(0x1010, input_.second);
        read(0x1015, stack + 0x100, "HOME=/ro");
        read(0x101a, stack + 0x108, "ot");
        lane_.gap(5);
        step(0x101f);
        Output unmapped;
        unmapped.varint(heap);
        unmapped.varint(0x1000);
        lane_.system_event(rxt::system_code::unmapped, std::move(unmapped));
        step(0x1024);
        lane_.finish(rxt::EndReason::completed, "");
    }

  private:
    void step(uint64_t offset, const std::vector<uint8_t> &bytes = {0x90})
    {
        lane_.instruction(lane_.site(base_ + offset, 0, {bytes.data(), bytes.size()}));
    }
    void call(uint64_t offset, uint64_t target)
    {
        const uint32_t distance = uint32_t(target - offset - 5);
        std::vector<uint8_t> bytes = {0xe8};
        for (unsigned byte = 0; byte < 4; ++byte)
            bytes.push_back(uint8_t(distance >> (8 * byte)));
        return_ = base_ + offset + 5;
        lane_.access(true, stack - 8, 8, return_);
        lane_.change(rsp, stack - 8);
        step(offset, bytes);
    }
    void back(uint64_t offset)
    {
        lane_.access(false, stack - 8, 8, return_);
        lane_.change(rsp, stack);
        step(offset, {0xc3});
    }
    // One instruction for each part of eight bytes.
    void use(bool is_write, uint64_t offset, uint64_t address, const std::string &text)
    {
        for (size_t at = 0; at < text.size(); at += 8)
        {
            const std::string part = text.substr(at, 8);
            uint64_t value = 0;
            for (size_t byte = 0; byte < part.size(); ++byte)
                value |= uint64_t(uint8_t(part[byte])) << (8 * byte);
            lane_.access(is_write, address + at, unsigned(part.size()), value);
            step(offset);
        }
    }
    void read(uint64_t offset, uint64_t address, const std::string &text)
    {
        use(false, offset, address, text);
    }
    void decode(uint64_t site, const std::string &text)
    {
        call(site, 0x1100);
        use(true, 0x1100, base_ + 0x2000, text);
        back(0x1110);
    }
    // As the system does it.
    void put(uint64_t address, const std::string &bytes)
    {
        lane_.memory(address, {reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size()});
    }

    rxt::LaneWriter lane_;
    const Input &input_;
    const uint64_t base_;
    uint64_t return_ = 0;
};

void write_recording(const fs::path &path, const TextProgram::Input &input)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::registers, Capability::reads,
          Capability::writes, Capability::external_writes, Capability::external_registers,
          Capability::modules, Capability::mappings, Capability::transitions, Capability::outcomes})
        config.capabilities |= uint64_t(capability);
    config.chunk_instructions = 7;
    for (const char *const name : {"rax", "rsp"})
        config.architecture.add(name, rxt::RegisterClass::scalar, 64);
    rxt::RecordingWriter file(
        [&](Bytes bytes)
        { out.write(reinterpret_cast<const char *>(bytes.data), std::streamsize(bytes.size)); },
        config);
    file.add_lane();
    TextProgram(file, input).run();
    file.finish();
}

// The ends have the zeros of the texts.
std::string whole(std::string text)
{
    text.resize((text.size() / 8 + 1) * 8);
    return text;
}

void write_recordings(const fs::path &directory)
{
    write_recording(directory / "strings.rxt",
                    {0x558123400000, whole("secret key"), whole("other words"), true});
    write_recording(directory / "strings-other.rxt",
                    {0x561234500000, whole("secret key"), whole("different words"), false});
}

// ---- Somebody who works with the program ----

class Program : public DatabaseReader
{
  public:
    DatabaseImage image;

    Program()
    {
        image.format = rxt::ImageFormat::elf;
        image.name = "first";
        image.digest.emplace().fill(0x11);
        image.isas = {rxt::Isa::x86_64};
        image.base = 0x10000;
        image.size = 0x4000;
    }
    DatabaseCode read(uint64_t, size_t size) override
    {
        return {std::vector<uint8_t>(size), std::vector<bool>(size), std::vector<bool>(size)};
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
    std::string name(uint64_t) override { return ""; }
    std::optional<Prototype> prototype(uint64_t) override { return std::nullopt; }
};

class Desk
{
  public:
    explicit Desk(const fs::path &root)
        : session_("/strings.i64", program_.image,
                   Session::Places{root / "cache", root / "data" / "traces.sqlite"})
    {
    }
    Value ask(const std::string &name, const std::string &options, uint64_t recording = 0,
              const std::string &path = "")
    {
        Progress progress;
        return parse_json(answer(session_, program_, {name, recording, path, options},
                                 [&](const std::function<void(Progress *)> &work)
                                 { work(&progress); }));
    }
    // The members of all rows of an answer, separated by spaces, or its error.
    std::string rows(const std::string &options, const std::vector<const char *> &names)
    {
        const Value answer = ask("strings", options);
        const Value *const list = answer.find("rows");
        if (!list)
            return answer.find("error")->find("code")->plain();
        std::string text;
        for (const Value &row : *list->items())
        {
            text += text.empty() ? "" : ", ";
            for (const char *const name : names)
                text += (name == names.front() ? "" : " ") + row.find(name)->plain();
        }
        const Value *const next = answer.find("next");
        return text + (next && !next->is_missing() ? "; " + next->plain() : "");
    }

  private:
    Program program_;
    Session session_;
};

const std::string wide_text = "Gr\xc3\xbcne Tinte";

void test_rows(Desk &desk)
{
    check_text(desk.rows("", {"first", "last", "text", "encoding", "size", "complete"}),
               "3 7 secret key utf-8 10 yes, 9 11 Gr\xc3\xbcne Tinte utf-16le 22 yes, "
               "14 14 other words utf-8 11 yes, 17 17 HOME=/root utf-8 10 no",
               "all texts");
    check_text(
        desk.rows("", {"begin", "end", "read", "written", "outside", "versions", "invocation"}),
        "unknown zero yes yes no 2 2, unknown zero yes yes yes 1 1, "
        "unknown zero no yes no 2 4, unknown unknown yes no no 1 1",
        "how they were used");
    check_text(desk.rows("", {"module", "offset", "database_address", "database_site"}),
               "0 0x2000 0x12000 0x11100, - - - 0x1100b, 0 0x2000 0x12000 0x11100, "
               "- - - 0x1101a",
               "their places");
    check_text(desk.rows(R"({"lifetime":true})", {"changed", "changed_by"}),
               "13 write, 12 change, 18 gap, 18 gap", "what became of their memory");
    const Value answer = desk.ask("strings", R"({"lifetime":true,"from":1,"limit":1})");
    const Value &mapped = *answer.find("rows")->items()->front().find("mapped");
    check_text(mapped.find("name")->plain() + " " + mapped.find("from")->plain() + " " +
                   mapped.find("until")->plain(),
               "[heap] 0 19", "the memory in which a text was");
    check_text(answer.find("count")->plain() + " " + answer.find("limited")->plain() + " " +
                   answer.find("next")->plain(),
               "4 no 2", "all of them were counted");
}

void test_choices(Desk &desk)
{
    const std::vector<const char *> names = {"text"};
    check_text(desk.rows(R"({"text":"WORD"})", names), "other words", "capital letters");
    check_text(desk.rows(R"({"text":"\u00fcne"})", names), wide_text, "other letters");
    check_text(desk.rows(R"({"encoding":["utf-16le","utf-16be"]})", names), wide_text, "encodings");
    check_text(desk.rows(R"({"complete":true,"least":11})", names), wide_text + ", other words",
               "long and complete ones");
    check_text(desk.rows(R"({"memory":"0x12008"})", names), "secret key, other words",
               "a place in the database");
    check_text(desk.rows(R"({"memory":"0x1200b"})", names), "", "behind them");
    check_text(desk.rows(R"({"recorded_memory":"0x7f0000100000:0x7f0000101000"})", names),
               wide_text, "recorded memory");
    check_text(desk.rows(R"({"limit":1,"from":2})", names), "other words; 3", "a part of the list");
    const std::vector<const char *> uses = {"text", "event", "first", "database_site",
                                            "invocation"};
    check_text(desk.rows(R"({"address":"0x11200"})", uses), "secret key 6 3 0x11200 3",
               "what one instruction used");
    check_text(desk.rows(R"({"within":3})", uses), "secret key 6 3 0x11200 3",
               "what an invocation used");
    check_text(desk.rows(R"({"within":2})", uses), "secret key 3 3 0x11100 2",
               "what another one wrote");
    check_text(desk.rows(R"({"events":"8:17"})", uses),
               wide_text + " 9 9 0x1100b 1, other words 14 14 0x11100 4, "
                           "HOME=/root 16 17 0x11015 1",
               "a part of the recording");
    desk.ask("select", R"({"events":"8:"})");
    check_text(desk.rows(R"({"memory":"0x12000"})", names), "other words", "only in the scope");
    desk.ask("select", R"({"everything":true})");
}

void test_functions(Desk &desk)
{
    const std::vector<const char *> names = {"text", "call", "database_call"};
    check_text(desk.rows(R"({"function":"0x11000"})", names),
               "secret key 1 0x11001, " + wide_text +
                   " 9 0x1100b, other words 12 0x11010, HOME=/root 17 0x1101a",
               "what a function and those that it called used");
    check_text(desk.rows(R"({"function":"0x11100"})", names),
               "secret key 3 0x11100, other words 14 0x11100", "two invocations");
    check_text(desk.ask("strings", R"({"function":"0x11100"})").find("runs")->plain(), "2",
               "how many there were");
    check_text(desk.rows(R"({"function":"0x11400"})", names), "", "a function that did not run");
}

void test_comparison(Desk &desk)
{
    const auto others = [&](const std::string &options)
    {
        const Value answer = desk.ask("strings", options);
        std::string text;
        for (const Value &row : *answer.find("rows")->items())
            for (const Value &other : *row.find("others")->items())
                text += (text.empty() ? "" : ", ") + other.find("recording")->plain() + " " +
                        other.find("state")->plain() + " " + other.find("event")->plain() + " " +
                        other.find("text")->plain();
        return text;
    };
    check_text(others(R"({"compare":true})"),
               "2 same 3 secret key, 2 missing - -, 2 different 3 secret key, 2 same 14 HOME=/root",
               "another recording of the program");
}

void test_wrong_questions(Desk &desk)
{
    for (const char *const options :
         {R"({"encoding":"latin-1"})", R"({"memory":"0x12000","recorded_memory":"0x12000"})",
          R"({"within":1,"function":"0x11000"})", R"({"within":6})", R"({"within":0})",
          R"({"limit":10000000})", R"({"unknown":1})"})
        check_text(desk.rows(options, {}), "invalid", options);
    check_text(desk.rows(R"({"function":"0x90000"})", {}), "unmapped", "an address of nothing");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 3 && std::string(argv[1]) == "--write")
    {
        write_recordings(argv[2]);
        return 0;
    }
    if (argc != 3)
    {
        std::fprintf(stderr, "usage: %s FIXTURES DIRECTORY\n", argv[0]);
        return 2;
    }
    const fs::path root = argv[2];
    fs::remove_all(root);
    fs::create_directories(root);
    {
        Desk desk(root);
        for (const char *const name : {"/strings.rxt", "/strings-other.rxt"})
            desk.ask("import", "", 0, argv[1] + std::string(name));
        for (const uint64_t number : {1, 2})
            check_text(desk.ask("status", R"({"wait":60000})", number).find("mapping")->plain(),
                       "verified", "the program is known");
        test_rows(desk);
        test_choices(desk);
        test_functions(desk);
        test_comparison(desk);
        test_wrong_questions(desk);
    }
    fs::remove_all(root);
    if (!failures)
        std::printf("trace text report tests passed\n");
    return failures != 0;
}
