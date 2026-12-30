// Calls as scripts and windows see them: rows, arguments, results and counts for
// the program of a database. The recording is calls.rxt of the fixtures. It is
// written again with --write FILE.
#include "trace/json.hpp"
#include "trace/requests.hpp"
#include "trace/rxt/writer.hpp"

#include <cstdio>
#include <fstream>
#include <map>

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

// ---- The recording ----

constexpr uint64_t program = 0x558123400000, library = 0x7f0000000000, stack = 0x7ffe1000;

enum Cell : uint16_t
{
    rax,
    rdi,
    rsi,
    rsp
};
using Changes = std::vector<std::pair<Cell, uint64_t>>;

class CallProgram
{
  public:
    explicit CallProgram(rxt::RecordingWriter &file) : lane_(file, "", 7) {}

    void run()
    {
        Output process;
        process.varint(7);
        process.varint(1);
        lane_.system_event(rxt::system_code::process, std::move(process));
        load(0, program, 0x4000, true, 0x11, "/bin/first");
        load(1, library, 0x2000, false, 0x22, "/lib/second.so");

        // main
        step(program + 0x1000, {0x90}, {{rdi, 2}, {rsi, 3}, {rsp, stack}});
        call(program + 0x1001, {0xe8, 0xfa, 0, 0, 0});
        add(5);
        // Again, with other numbers.
        step(program + 0x1006, {0x75, 0xf9}, {{rdi, 10}, {rsi, 0xfffffffc}});
        call(program + 0x1001, {0xe8, 0xfa, 0, 0, 0});
        add(6);
        step(program + 0x1006, {0x75, 0xf9}, {{rdi, program + 0x2000}, {rax, program + 0x1200}});
        call(program + 0x1008, {0xff, 0xd0});

        // show, which calls the library with an import stub.
        call(program + 0x1200, {0xe8, 0xfb, 0, 0, 0});
        step(program + 0x1300, {0xff, 0x25, 0xfa, 0x0c, 0, 0});
        step(library + 0x1000, {0x90}, {{rax, 1}});
        back(library + 0x1001);
        // The emulator does this one itself.
        call(program + 0x1205, {0xff, 0x15, 0, 0, 0, 0});
        carry_out("fill", {program + 0x2000, 8}, 0x77);
        call(program + 0x120b, {0xe8, 0xf0, 1, 0, 0});
        // It goes back to main like `longjmp`.
        step(program + 0x1400, {0xff, 0xe0}, {{rsp, stack}, {rdi, 1}, {rsi, 1}});
        depth_ = 0;

        call(program + 0x100a, {0xe8, 0xf1, 4, 0, 0});
        // It has nothing else to do after its last call.
        step(program + 0x1500, {0xe9, 0xfb, 0xfb, 0xff, 0xff});
        add(2);
        step(program + 0x100f, {0x90});
        call(program + 0x1010, {0xe8, 0xeb, 4, 0, 0});
        step(program + 0x1500, {0xe9, 0xfb, 0xfb, 0xff, 0xff});
        lane_.finish(rxt::EndReason::completed, "");
    }

    // A machine whose kernel starts two programs that are at the same address.
    void run_machine()
    {
        constexpr uint64_t kernel = 0xffffffff81000000, user = 0x401000;
        load(0, kernel, 0x4000, true, 0x11, "/bin/first");
        for (const uint64_t root : {0x1000, 0x2000, 0x1000})
        {
            Output tables;
            for (const uint64_t field : {uint64_t(1), root, uint64_t(0), uint64_t(0)})
                tables.varint(field);
            lane_.system_event(rxt::system_code::translation, std::move(tables));
            step(kernel + 0x1000, {0x90}, {{rsp, stack}});
            call(kernel + 0x1001, {0xe8, 0xfa, 0, 0, 0});
            back(kernel + 0x1100);
            step(kernel + 0x1006, {0xff, 0xe0}, {{rax, user}});
            call(user, {0xe8, 0xfb, 0, 0, 0});
            back(user + 0x100);
            step(user + 5, {0xff, 0xe0}, {{rax, kernel + 0x1000}});
        }
        lane_.finish(rxt::EndReason::completed, "");
    }

  private:
    void load(uint64_t number, uint64_t base, uint64_t size, bool is_program, uint8_t digest,
              const char *path)
    {
        Output module;
        for (const uint64_t field : {number, base, size, uint64_t(0), uint64_t(is_program),
                                     uint64_t(rxt::ImageFormat::elf)})
            module.varint(field);
        module.data({});
        const std::vector<uint8_t> bytes(32, digest);
        module.data({bytes.data(), bytes.size()});
        module.text(path);
        lane_.system_event(rxt::system_code::loaded, std::move(module));
    }
    void step(uint64_t address, const std::vector<uint8_t> &bytes, const Changes &changes = {})
    {
        for (const auto &[cell, value] : changes)
            lane_.change(cell, value);
        lane_.instruction(lane_.site(address, 0, {bytes.data(), bytes.size()}));
    }
    void call(uint64_t address, const std::vector<uint8_t> &bytes)
    {
        depth_ += 8;
        lane_.access(true, stack - depth_, 8, address + bytes.size());
        step(address, bytes, {{rsp, stack - depth_}});
        returns_.push_back(address + bytes.size());
    }
    void back(uint64_t address)
    {
        lane_.access(false, stack - depth_, 8, returns_.back());
        returns_.pop_back();
        depth_ -= 8;
        step(address, {0xc3}, {{rsp, stack - depth_}});
    }
    void add(uint64_t sum)
    {
        step(program + 0x1100, {0x8d, 0x04, 0x37}, {{rax, sum}});
        back(program + 0x1103);
    }
    void carry_out(const char *name, const std::vector<uint64_t> &arguments, uint64_t value)
    {
        Output called;
        called.varint(7);
        called.varint(0);
        called.text(name);
        called.varint(arguments.size());
        for (const uint64_t argument : arguments)
            called.varint(argument);
        lane_.system_event(rxt::system_code::called, std::move(called));
        Output returned;
        for (const uint64_t field : {uint64_t(7), uint64_t(0), uint64_t(0), value})
            returned.varint(field);
        lane_.system_event(rxt::system_code::returned, std::move(returned));
        depth_ -= 8;
        returns_.pop_back();
        for (const auto &[cell, contents] : Changes{{rax, value}, {rsp, stack - depth_}})
        {
            Output change;
            change.varint(cell);
            change.u64(contents);
            // The writer does not know these. The next instructions change both, so
            // that no chunk starts with what it knows.
            lane_.system_event(uint16_t(rxt::EventCode::registers), std::move(change));
        }
    }

    rxt::LaneWriter lane_;
    uint64_t depth_ = 0;
    std::vector<uint64_t> returns_;
};

void write_recording(const fs::path &path, void (CallProgram::*run)() = &CallProgram::run)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::registers, Capability::reads,
          Capability::writes, Capability::external_writes, Capability::external_registers,
          Capability::modules, Capability::system_calls, Capability::transitions,
          Capability::outcomes})
        config.capabilities |= uint64_t(capability);
    config.chunk_instructions = 5;
    for (const char *const name : {"rax", "rdi", "rsi", "rsp"})
        config.architecture.add(name, rxt::RegisterClass::scalar, 64);
    rxt::RecordingWriter file(
        [&](Bytes bytes)
        { out.write(reinterpret_cast<const char *>(bytes.data), std::streamsize(bytes.size)); },
        config);
    file.add_lane();
    CallProgram lane(file);
    (lane.*run)();
    file.finish();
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
    std::vector<DatabaseFunction> functions() override
    {
        std::vector<DatabaseFunction> result;
        for (const uint64_t start : {0x11000, 0x11100, 0x11200, 0x11300, 0x11400})
            result.push_back({start, {{start, start + 0xff}}});
        return result;
    }
    std::string name(uint64_t address) override
    {
        const std::map<uint64_t, std::string> names = {{0x11100, "add"}, {0x12000, "greeting"}};
        const auto found = names.find(address);
        return found == names.end() ? "" : found->second;
    }
    std::optional<Prototype> prototype(uint64_t address) override
    {
        NumberLook number, pointer;
        number.is_signed = true;
        pointer.kind = NumberLook::Kind::address;
        const Parameter result{"", "int", number, 4, "eax", {}};
        if (address == 0x11100)
            return Prototype{
                {{"a", "int", number, 4, "edi", {}}, {"b", "int", number, 4, "esi", {}}},
                result,
                false};
        if (address == 0x11200)
            // One register that the recording does not have, and one on the stack.
            return Prototype{{{"text", "char *", pointer, 8, "rdi", {}},
                              {"more", "int", number, 4, "r9d", {}},
                              {"last", "int", number, 4, "", 0}},
                             std::nullopt,
                             true};
        if (address == 0x11300)
            return Prototype{{{"s", "const char *", pointer, 8, "rdi", {}}}, result, false};
        return std::nullopt;
    }
};

class Desk
{
  public:
    explicit Desk(const fs::path &root)
        : session_("/calls.i64", program_.image,
                   Session::Places{root / "cache", root / "data" / "traces.sqlite"})
    {
    }
    Value ask(const std::string &name, const std::string &options, const std::string &path = "")
    {
        Progress progress;
        return parse_json(answer(session_, program_, {name, 0, path, options},
                                 [&](const std::function<void(Progress *)> &work)
                                 { work(&progress); }));
    }
    // The members of all rows of an answer about calls, separated by spaces.
    std::string rows(const std::string &options, const std::vector<const char *> &names)
    {
        return rows_of(ask("calls", options), names);
    }
    static std::string rows_of(const Value &answer, const std::vector<const char *> &names)
    {
        const Value *const list = answer.find("rows");
        if (!list)
            return answer.json();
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
    // Names and texts of the arguments, and the result.
    std::string values(const std::string &options)
    {
        const Value answer = ask("calls", options);
        std::string text;
        for (const Value &row : *answer.find("rows")->items())
        {
            text += text.empty() ? "" : ", ";
            const Value &arguments = *row.find("arguments");
            if (arguments.is_missing())
            {
                text += "?";
                continue;
            }
            text += "(";
            for (const Value &argument : *arguments.items())
                text += (text.back() == '(' ? "" : " ") + argument.find("name")->plain() + "=" +
                        argument.find("text")->plain();
            const Value &result = *row.find("result");
            text += ")" + (result.is_missing() ? "" : " " + result.find("text")->plain());
        }
        return text;
    }
    std::string error(const std::string &options)
    {
        const Value answer = ask("calls", options);
        const Value *const error = answer.find("error");
        return error ? error->find("code")->plain() : "none";
    }

  private:
    Program program_;
    Session session_;
};

void test_rows(Desk &desk)
{
    const std::vector<const char *> tree = {"invocation", "caller", "depth", "kind", "end",
                                            "certain",    "call",   "first", "last", "next"};
    check_text(desk.rows("", tree), "1 - 0 start unfinished yes - 0 23 -",
               "where the thread began");
    check_text(desk.rows(R"({"by":1})", tree),
               "2 1 1 call returned yes 1 2 3 4, 3 1 1 call returned yes 5 6 7 8, "
               "4 1 1 call left yes 9 10 16 -, 8 1 1 call returned yes 17 18 20 21, "
               "9 1 1 call unfinished yes 22 23 23 -",
               "what it called");
    check_text(desk.rows(R"({"by":1,"from":1,"limit":2})", {"invocation"}), "3, 4; 3",
               "a part of the list");
    check_text(desk.rows(R"({"by":1,"from":9})", {"invocation"}), "", "behind the list");
    const std::vector<const char *> places = {
        "database_site", "database_address", "module",         "offset",
        "indirect",      "reached_module",   "reached_offset", "database_reached"};
    check_text(desk.rows(R"({"by":4})", places),
               "0x11200 0x11300 0 0x1300 no 1 0x1000 -, 0x11205 - - - yes - - -, "
               "0x1120b 0x11400 0 0x1400 no - - -",
               "calls of a stub, of the emulator, and of a function that did not return");
    check_text(desk.rows(R"({"at":13})", {"invocation", "first", "database_address"}),
               "5 11 0x11300, 4 10 0x11200, 1 0 0x11000", "the callers of an event");
    const Value show = desk.ask("calls", R"({"by":4})");
    check_text(show.find("invocation")->find("instructions")->plain() + " " +
                   show.find("invocation")->find("own")->plain() + " " +
                   show.find("invocation")->find("calls")->plain(),
               "7 3 3", "the invocation itself");
    check_text(show.find("rows")->items()->at(1).find("emulated")->json(),
               R"({"name":"fill","arguments":["0x558123402000","0x8"],"value":"0x77"})",
               "what the emulator did");
}

void test_entries(Desk &desk)
{
    const std::vector<const char *> names = {"event", "entered", "invocation"};
    check_text(desk.rows(R"({"address":"0x11100"})", names), "2 call 2, 6 call 3, 19 jump 8",
               "how execution came to a function");
    check_text(desk.rows(R"({"address":"0x11100","from":3,"limit":1})", names), "6 call 3; 19",
               "a part of them");
    check_text(desk.rows(R"({"recorded_address":"0x1000","module":1})", names), "12 jump 5",
               "a function of the library");
    check_text(desk.rows(R"({"address":"0x11006"})", names), "4 jump 1",
               "code that runs again in the same invocation");
    check_text(desk.rows(R"({"address":"0x11006","from":5})", names), "",
               "the same when the first time is not wanted");
    desk.ask("select", R"({"events":"5:12"})");
    check_text(desk.rows(R"({"address":"0x11100"})", names), "6 call 3", "only in the scope");
    check_text(desk.rows(R"({"address":"0x11100","everything":true})", names),
               "2 call 2, 6 call 3, 19 jump 8", "more than the scope");
    desk.ask("select", R"({"everything":true})");
}

void test_values(Desk &desk)
{
    check_text(desk.values(R"({"by":1,"values":true})"),
               "(a=2 b=3) 5, (a=10 b=-4) 6, (text=greeting more=- last=-), ?, ?",
               "what functions were given and gave back");
    check_text(desk.values(R"({"by":4,"values":true})"), "(s=greeting) 1, ?, ?",
               "the function behind a stub");
    const Value answer = desk.ask("calls", R"({"by":1,"values":true,"from":2,"limit":1})");
    const Value &row = answer.find("rows")->items()->front();
    check_text(row.find("arguments")->items()->front().json(),
               R"({"name":"text","type":"char *","value":"0x558123402000","text":"greeting",)"
               R"("database_value":"0x12000"})",
               "a pointer");
    check_text(row.find("variadic")->json(), "true", "more arguments are possible");
    const Value observed =
        desk.ask("values", R"({"address":"0x11100","of":"rdi","history":true,"invocations":true})");
    check_text(Desk::rows_of(observed, {"event", "invocation", "value"}),
               "2 2 0x2, 6 3 0xa, 19 8 0x1", "the invocations in which something had a value");
    check_text(desk.ask("values", R"({"address":"0x11100","of":"rdi","invocations":true})")
                   .find("error")
                   ->find("code")
                   ->plain(),
               "invalid", "invocations without a history");
}

void test_counts(Desk &desk)
{
    check_text(
        desk.rows(R"({"count":true})", {"count", "first", "last", "indirect", "database_origin",
                                        "database_site", "database_address", "reached_offset"}),
        "2 1 5 no - 0x11001 0x11100 -, 1 9 9 yes - 0x11008 0x11200 -, "
        "1 17 17 no - 0x1100a 0x11500 -, 1 22 22 no - 0x11010 0x11500 -, "
        "1 10 10 no 0x11200 0x11200 0x11300 0x1000, 1 14 14 yes 0x11200 0x11205 - -, "
        "1 15 15 no 0x11200 0x1120b 0x11400 -",
        "how often each call was made");
    const std::vector<const char *> functions = {
        "count", "sites", "indirect", "database_caller", "database_address", "reached_module"};
    check_text(desk.rows(R"({"count":true,"functions":true})", functions),
               "2 1 0 0x11000 0x11100 -, 2 2 0 0x11000 0x11500 -, 1 1 1 0x11000 0x11200 -, "
               "1 1 1 0x11200 - -, 1 1 0 0x11200 0x11300 1, 1 1 0 0x11200 0x11400 -",
               "calls between functions");
    check_text(desk.rows(R"({"count":true,"functions":true,"limit":1,"from":1})", functions),
               "2 2 0 0x11000 0x11500 -; 2", "a part of them");
    check_text(desk.rows(R"({"count":true,"address":"0x11100"})", {"database_site", "count"}),
               "0x11001 2", "callers of a function");
    check_text(desk.rows(R"({"count":true,"recorded_address":"0x1000","module":1})",
                         {"database_site", "count"}),
               "0x11200 1", "callers of a function behind a stub");
    check_text(desk.rows(R"({"count":true,"site":"0x11200:0x11300"})", {"database_site"}),
               "0x11200, 0x11205, 0x1120b", "calls of a function");
    check_text(
        desk.rows(R"({"count":true,"recorded_site":"0x1205","site_module":0})", {"database_site"}),
        "0x11205", "a call at an offset in an image");
    check_text(desk.rows(R"({"count":true,"events":"5:10"})", {"first"}), "5, 9",
               "calls in a part of the recording");
    check_text(desk.ask("calls", R"({"count":true,"limit":0})").find("count")->plain(), "8",
               "all calls");
}

// The kernel is the same one in both address spaces, and the programs are not.
void test_machine(Desk &desk)
{
    const std::vector<const char *> places = {"count", "first",         "last",
                                              "space", "database_site", "site"};
    check_text(desk.rows(R"({"count":true})", places),
               "3 1 15 - 0x11001 0xffffffff81001001, 2 4 18 0 - 0x401000, 1 11 11 1 - 0x401000",
               "calls of a machine");
    check_text(desk.rows(R"({"count":true,"space":1})", places),
               "1 11 11 1 - 0x401000, 1 8 8 - 0x11001 0xffffffff81001001",
               "calls in one address space");
    check_text(desk.rows(R"({"count":true,"functions":true})",
                         {"count", "sites", "space", "database_caller", "address"}),
               "3 1 - 0x11000 0xffffffff81001100, 2 1 0 - 0x401100, 1 1 1 - 0x401100",
               "functions of a machine");
}

void test_wrong_questions(Desk &desk)
{
    for (const char *const options :
         {R"({"at":25})", R"({"by":10})", R"({"by":0})", R"({"at":1,"by":1})",
          R"({"at":1,"lane":0})", R"({"at":1,"limit":2})", R"({"by":1,"count":true})",
          R"({"process":7})", R"({"changes":"rax","count":true})", R"({"site":"0x11200"})",
          R"({"functions":true})", R"({"count":true,"values":true})",
          R"({"count":true,"site":"0x11200","site_module":0})", R"({"count":true,"site_module":2})",
          R"({"unknown":1})"})
        check_text(desk.error(options), "invalid", options);
    check_text(desk.error(R"({"address":"0x90000"})"), "unmapped", "an address of nothing");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc == 3 && std::string(argv[1]) == "--write")
    {
        write_recording(argv[2]);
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
        desk.ask("import", "", std::string(argv[1]) + "/calls.rxt");
        check_text(desk.ask("status", R"({"wait":60000})").find("mapping")->plain(), "verified",
                   "the program is known");
        test_rows(desk);
        test_entries(desk);
        test_values(desk);
        test_counts(desk);
        test_wrong_questions(desk);
    }
    {
        const fs::path machine = root / "machine.rxt";
        write_recording(machine, &CallProgram::run_machine);
        Desk desk(root / "machine");
        desk.ask("import", "", machine.u8string());
        check_text(desk.ask("status", R"({"wait":60000})").find("mapping")->plain(), "verified",
                   "the kernel is known");
        test_machine(desk);
    }
    fs::remove_all(root);
    if (!failures)
        std::printf("trace call report tests passed\n");
    return failures != 0;
}
