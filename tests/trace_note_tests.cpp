// Notes for the text of a function, made from the recording of a small program
// whose values are known.
#include "trace/json.hpp"
#include "trace/note_request.hpp"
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
    std::fprintf(stderr, "FAIL: %s\n  found\n%s\n  wanted\n%s\n", description.c_str(),
                 found.c_str(), wanted.c_str());
    ++failures;
}

// The function that the decompiler shows as
//
//   0  int choose(int count, int (*action)(int))
//   1  {
//   2    if (count != 0 && count > 5)
//   3      result = 0;
//   4    else
//   5      result = 1;
//   6    saved = action(result);
//   7    *place = saved;
//   8    return saved;
//   9  }
struct Code
{
    uint64_t offset;
    std::vector<uint8_t> bytes;
};
const std::vector<Code> &function_code()
{
    static const std::vector<Code> code = {
        {0x1000, {0x90}},                   // nop
        {0x1001, {0x85, 0xff}},             // test edi, edi
        {0x1003, {0x74, 0x05}},             // jz 100a
        {0x1005, {0x83, 0xff, 0x05}},       // cmp edi, 5
        {0x1008, {0x7f, 0x07}},             // jg 1011
        {0x100a, {0xb8, 0x01, 0, 0, 0}},    // mov eax, 1
        {0x100f, {0xeb, 0x05}},             // jmp 1016
        {0x1011, {0xb8, 0x00, 0, 0, 0}},    // mov eax, 0
        {0x1016, {0xff, 0xd2}},             // call rdx
        {0x1018, {0x89, 0xc1}},             // mov ecx, eax
        {0x101a, {0x89, 0x0d, 0, 0, 0, 0}}, // mov [2000], ecx
        {0x1020, {0xc3}},                   // ret
        {0x1100, {0xc3}},                   // ret
        {0x1200, {0xc3}},                   // ret
    };
    return code;
}

constexpr uint64_t recorded_base = 0x558123400000, database_base = 0x10000;
constexpr uint64_t caller = 0x401000, foreign = 0x402000;
constexpr uint16_t rax = 0, rcx = 1, rdx = 2, rdi = 3;

// A call of the function.
struct Call
{
    uint64_t context;
    int32_t count;
    // Where `action` is, and what it returns.
    uint64_t action;
    int32_t returned;
};

class Recorder
{
  public:
    explicit Recorder(const fs::path &path, const std::vector<rxt::Capability> &missing = {})
        : out_(path, std::ios::binary | std::ios::trunc),
          file_(
              [this](Bytes bytes)
              {
                  out_.write(reinterpret_cast<const char *>(bytes.data),
                             std::streamsize(bytes.size));
              },
              make_config(missing)),
          lane_((file_.add_lane(), file_), "", 1)
    {
        Output process;
        process.varint(102);
        process.varint(1);
        lane_.system_event(rxt::system_code::process, std::move(process));
        Output module;
        for (const uint64_t field : {uint64_t(0), recorded_base, uint64_t(0x4000), uint64_t(0),
                                     uint64_t(1), uint64_t(rxt::ImageFormat::elf)})
            module.varint(field);
        module.data({});
        const std::vector<uint8_t> digest(32, 0x11);
        module.data({digest.data(), digest.size()});
        module.text("/bin/first");
        lane_.system_event(rxt::system_code::loaded, std::move(module));
    }

    void call(const Call &call)
    {
        if (call.context != context_)
            lane_.switch_to(call.context);
        context_ = call.context;
        lane_.change(rdi, uint64_t(uint32_t(call.count)));
        lane_.change(rdx, call.action);
        run_at(caller, {0xe8, 0, 0, 0, 0});
        run(0x1000);
        run(0x1001);
        run(0x1003);
        bool is_true = false;
        if (call.count)
        {
            run(0x1005);
            run(0x1008);
            is_true = call.count > 5;
        }
        lane_.change(rax, !is_true);
        run(is_true ? 0x1011 : 0x100a);
        if (!is_true)
            run(0x100f);
        run(0x1016);
        lane_.change(rax, uint64_t(uint32_t(call.returned)));
        if (call.action - recorded_base < 0x4000)
            run(call.action - recorded_base);
        else
            run_at(call.action, {0xc3});
        lane_.change(rcx, uint64_t(uint32_t(call.returned)));
        run(0x1018);
        lane_.access(true, recorded_base + 0x2000, 4, uint32_t(call.returned));
        run(0x101a);
        run(0x1020);
        run_at(caller + 5, {0x90});
    }
    // Other code runs at an offset.
    void patch(uint64_t offset) { run_at(recorded_base + offset, {0x91}); }
    void finish()
    {
        lane_.finish(rxt::EndReason::completed, "");
        file_.finish();
        out_.close();
    }

  private:
    static rxt::Config make_config(const std::vector<rxt::Capability> &missing)
    {
        using rxt::Capability;
        rxt::Config config;
        for (const Capability capability :
             {Capability::instruction_bytes, Capability::registers, Capability::reads,
              Capability::writes, Capability::external_registers, Capability::modules,
              Capability::transitions, Capability::outcomes})
            if (std::find(missing.begin(), missing.end(), capability) == missing.end())
                config.capabilities |= uint64_t(capability);
        config.chunk_instructions = 16;
        for (const char *const name : {"rax", "rcx", "rdx", "rdi"})
            config.architecture.add(name, rxt::RegisterClass::scalar, 64);
        return config;
    }
    void run(uint64_t offset)
    {
        for (const Code &code : function_code())
            if (code.offset == offset)
                run_at(recorded_base + offset, code.bytes);
    }
    void run_at(uint64_t address, const std::vector<uint8_t> &bytes)
    {
        lane_.instruction(lane_.site(address, 64, {bytes.data(), bytes.size()}));
    }

    std::ofstream out_;
    rxt::RecordingWriter file_;
    rxt::LaneWriter lane_;
    uint64_t context_ = 1;
};

class Program : public DatabaseReader
{
  public:
    DatabaseImage image;
    FunctionText text;

    explicit Program(uint64_t base)
    {
        image.format = rxt::ImageFormat::elf;
        image.name = "first";
        image.digest.emplace().fill(0x11);
        image.isas = {rxt::Isa::x86_64};
        image.base = base;
        image.size = 0x4000;
        make_text();
    }
    DatabaseCode read(uint64_t address, size_t size) override
    {
        DatabaseCode code;
        code.bytes.resize(size);
        code.is_known.resize(size);
        code.is_fixed.resize(size);
        for (const Code &item : function_code())
            for (size_t at = 0; at < item.bytes.size(); ++at)
            {
                const uint64_t place = image.base + item.offset + at - address;
                if (place >= size)
                    continue;
                code.bytes[size_t(place)] = item.bytes[at];
                code.is_known[size_t(place)] = true;
            }
        return code;
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
    std::string name(uint64_t address) override
    {
        return address == image.base + 0x1100 ? "first_action" : "";
    }
    FunctionText read_text(uint64_t address) override
    {
        if (address != text.address)
            throw UnavailableError("there is no function at this address");
        return text;
    }
    void add_site(Site::Kind kind, uint32_t line, uint64_t offset, const std::string &label,
                  bool is_obvious, const std::string &place, bool is_detail = false)
    {
        Site &site = text.sites.emplace_back();
        site.kind = kind;
        site.line = line;
        site.address = image.base + offset;
        site.label = label;
        site.is_obvious = is_obvious;
        site.place = place;
        site.look.is_signed = true;
        site.is_detail = is_detail;
    }

  private:
    void make_text()
    {
        const auto at = [&](uint64_t offset) { return image.base + offset; };
        text.address = at(0x1000);
        text.header = 0;
        text.lines = {{2, {{at(0x1001), at(0x1009)}}}, {3, {{at(0x1011), at(0x1015)}}},
                      {5, {{at(0x100a), at(0x1010)}}}, {6, {{at(0x1016), at(0x1019)}}},
                      {7, {{at(0x101a), at(0x101f)}}}, {8, {{at(0x1020), at(0x1020)}}}};
        add_site(Site::Kind::value, 0, 0x1000, "count", false, "edi");
        add_site(Site::Kind::branch, 2, 0x1003, "", false, "");
        text.sites.back().ways = {{at(0x1003), at(0x100a), false},
                                  {at(0x1008), at(0x1011), true},
                                  {at(0x1008), at(0x100a), false}};
        add_site(Site::Kind::value, 3, 0x1011, "result", true, "eax:after");
        add_site(Site::Kind::value, 5, 0x100a, "result", true, "eax:after");
        add_site(Site::Kind::call, 6, 0x1016, "action", false, "");
        text.sites.back().is_indirect = true;
        add_site(Site::Kind::value, 6, 0x1016, "result", false, "eax");
        add_site(Site::Kind::value, 6, 0x1018, "returned", false, "eax:returned");
        add_site(Site::Kind::value, 7, 0x101a, "*place", true, "write");
        add_site(Site::Kind::value, 7, 0x101a, "saved", false, "ecx", true);

        Variable &saved = text.variables.emplace_back();
        saved.name = "saved";
        saved.type = "int";
        saved.location = "ecx";
        saved.look.is_signed = saved.is_address_taken = true;
        saved.definitions = {{at(0x1018), "ecx:after", "", 6}, {at(0x1018), "", "a reason", 7}};
        Variable &wide = text.variables.emplace_back();
        wide.name = "wide";
        wide.type = "double";
        wide.look.kind = NumberLook::Kind::floating;
        wide.definitions = {{at(0x1018), "xmm0:after", "", 6}};
    }
};

struct Desk
{
    Program program;
    Session session;

    explicit Desk(const fs::path &recording)
        : program(database_base), session("", program.image, {})
    {
        ask("import", "", recording.u8string());
        ask("status", R"({"wait":60000})");
    }
    Value ask(const std::string &name, const std::string &options = "",
              const std::string &path = "", uint64_t recording = 0)
    {
        Progress progress;
        return parse_json(answer(session, program, {name, recording, path, options},
                                 [&](const std::function<void(Progress *)> &work)
                                 { work(&progress); }));
    }
    // What the text shows, one line of it below the other.
    std::string show(const std::string &options, const std::string &function = "0x11000")
    {
        const Value found = ask("notes", "{\"function\":\"" + function + "\"," + options + "}");
        const Value *lines = found.find("lines");
        if (!lines)
            return found.find("error")->json();
        std::string text;
        for (const Value &line : *lines->items())
            text += line.find("line")->plain() + ": " + *line.find("text")->get_text() + '\n';
        return text;
    }
    // The details of a line.
    std::string details(const std::string &options, uint64_t line)
    {
        const Value found = ask("notes", R"({"function":"0x11000",)" + options + "}");
        std::string text;
        if (!found.find("rows"))
            return found.json();
        for (const Value &row : *found.find("rows")->items())
            if (*row.find("line")->get_number() == line)
                for (const Value &detail : *row.find("details")->items())
                    text += *detail.get_text() + '\n';
        return text;
    }
};

std::string get(const Value &value, const char *name)
{
    const Value *found = value.find(name);
    return found ? found->json() : "nothing";
}

const uint64_t first_action = recorded_base + 0x1100, second_action = recorded_base + 0x1200;
const std::vector<Call> &all_calls()
{
    // Each has 11 or 13 events.
    static const std::vector<Call> calls = {{1, 0, first_action, 40000}, {1, 3, first_action, -1},
                                            {2, 7, second_action, 5},    {1, 9, foreign, 6},
                                            {2, 9, first_action, 7},     {1, -2, first_action, 7}};
    return calls;
}

void test_modes(const fs::path &folder)
{
    const fs::path path = folder / "notes.rxt";
    Recorder recorder(path);
    for (const Call &call : all_calls())
        recorder.call(call);
    recorder.finish();
    Desk desk(path);
    check_text(
        desk.show(R"("mode":"standard")"),
        u8"0: entered 6 times \u00b7 count -2\u20139\n"
        u8"2: True 3 \u00b7 False 3\n"
        "3: 0\n"
        "5: 1\n"
        u8"6: 6 calls \u00b7 3 observed destinations \u00b7 result 0 \u00d7 3 \u00b7 1 \u00d7 3"
        u8" \u00b7 returned -1\u201340000\n"
        u8"7: -1\u201340000\n",
        "what a line shows");
    check_text(desk.show(R"("mode":"minimal")"),
               "0: entered 6 times\n"
               "2: 6 executions\n"
               "3: 3 executions\n"
               "5: 3 executions\n"
               "6: 6 executions\n"
               "7: 6 executions\n"
               "8: 6 executions\n",
               "how often each line was executed");
    check_text(desk.show(R"("mode":"standard","filter":{"context":2})"),
               u8"0: entered 2 times \u00b7 count 7 \u00d7 1 \u00b7 9 \u00d7 1\n"
               u8"2: True 2 \u00b7 False 0\n"
               "3: 0\n"
               u8"6: 2 calls \u00b7 2 observed destinations \u00b7 result 0"
               u8" \u00b7 returned 5 \u00d7 1 \u00b7 7 \u00d7 1\n"
               u8"7: 5 \u00d7 1 \u00b7 7 \u00d7 1\n",
               "only one thread");
    check_text(
        desk.show(R"("mode":"detailed","filter":{"context":2})"),
        u8"0: entered 2 times \u00b7 count 7 \u00d7 1 \u00b7 9 \u00d7 1 (edi, #27\u2013#53)\n"
        u8"2: 2 executions \u00b7 True 2 \u00b7 False 0\n"
        u8"3: 2 executions \u00b7 0 (eax:after, #32\u2013#58)\n"
        "5: not observed\n"
        u8"6: 2 executions \u00b7 2 calls \u00b7 2 observed destinations \u00b7 result 0 (eax, "
        u8"#33\u2013#59) \u00b7 returned 5 \u00d7 1 \u00b7 7 \u00d7 1 (eax:returned, "
        u8"#35\u2013#61)\n"
        u8"7: 2 executions \u00b7 5 \u00d7 1 \u00b7 7 \u00d7 1 (write, #36\u2013#62) \u00b7 "
        u8"saved 5 \u00d7 1 \u00b7 7 \u00d7 1 (ecx, #36\u2013#62)\n"
        "8: 2 executions\n",
        "where values come from");
    check_text(desk.details(R"("mode":"standard")", 6),
               u8"action, call at 0x11016: 6 calls \u00b7 3 observed destinations\n"
               u8"  first_action \u00d7 4, first #6\n"
               u8"  0x402000 \u00d7 1, first #46\n"
               u8"  0x11200 \u00d7 1, first #33\n"
               u8"result, eax before the instruction at 0x11016: 2 different values, #6\u2013#73\n"
               u8"  0 \u00d7 3, first #33\n"
               u8"  1 \u00d7 3, first #6\n"
               u8"returned, eax when the call has returned at 0x11018: 5 different values, "
               u8"#8\u2013#75\n"
               u8"  7 \u00d7 2, first #61\n"
               u8"  5 \u00d7 1, first #35\n"
               u8"  6 \u00d7 1, first #48\n"
               u8"  40000 \u00d7 1, first #8\n"
               u8"  -1 \u00d7 1, first #22\n",
               "everything about a line");

    // While the other thread waits for the action, after its call, and later.
    check_text(desk.show(R"("mode":"historical","event":33)"),
               u8"0: entered at #27 \u00b7 count 7 (#27)\n"
               u8"2: True (#31)\n"
               u8"3: 0 (#32)\n"
               u8"6: called \u2192 0x11200 (#33) \u00b7 result 0 (#33)\n",
               "a call that has not returned");
    check_text(desk.show(R"("mode":"historical","event":10)"),
               u8"0: entered at #1 \u00b7 count 0 (#1)\n"
               u8"2: False (#3)\n"
               u8"5: 1 (#4)\n"
               u8"6: called \u2192 first_action (#6) \u00b7 result 1 (#6) \u00b7 returned 40000 "
               u8"(#8)\n"
               u8"7: 40000 (#9)\n",
               "a condition that the first part decides");
    check_text(desk.show(R"("mode":"historical","event":14)"),
               u8"0: entered at #13 \u00b7 count 3 (#13)\n",
               "a function that has just begun again");
    check_text(desk.show(R"("mode":"historical","event":0)"), "", "a time before the function");

    for (const char *const options :
         {R"("mode":"off")", R"("mode":"nonsense")", R"("mode":"historical")", R"("event":3)",
          R"("mode":"historical","event":100000)", R"("filter":{"address":"0x11000"})",
          R"("filter":{"nonsense":1})", R"("filter":{"module":0})"})
        check_text(get(parse_json(desk.show(options)), "code"), "\"invalid\"",
                   std::string("refused: ") + options);
    check_text(get(*desk.ask("notes", R"({"function":"0x11001"})").find("error"), "code"),
               "\"unavailable\"", "a function without text");

    // The recording stays the same when the program moves in the database.
    const std::string before = desk.show(R"("mode":"standard")");
    desk.program = Program(0x7000000);
    desk.session.set_program(desk.program.image);
    desk.ask("status", R"({"wait":60000})");
    check_text(desk.show(R"("mode":"standard")", "0x7001000"), before, "a program that was moved");
}

void test_other_code(const fs::path &folder)
{
    const fs::path path = folder / "other.rxt";
    Recorder recorder(path);
    recorder.call({1, 9, first_action, 1});
    for (const uint64_t offset : {0x1011, 0x1000, 0x1020, 0x1011})
        recorder.patch(offset);
    recorder.finish();
    Desk desk(path);
    check_text(desk.show(R"("mode":"detailed")"),
               u8"0: entered 1 time \u00b7 count 9 (edi, #1)\n"
               u8"2: 1 execution \u00b7 True 1 \u00b7 False 0\n"
               u8"3: 1 execution \u00b7 0 (eax:after, #6)\n"
               "5: not observed\n"
               u8"6: 1 execution \u00b7 1 call \u2192 first_action \u00b7 result 0 (eax, #7) "
               u8"\u00b7 returned 1 (eax:returned, #9)\n"
               u8"7: 1 execution \u00b7 1 (write, #10) \u00b7 saved 1 (ecx, #10)\n"
               "8: 1 execution\n",
               "code that is not in the database does not count");
    check_text(desk.details(R"("mode":"standard")", 3),
               "result, eax after the instruction at 0x11011: always the same value, #6\n"
               u8"  0 \u00d7 1, first #6\n"
               "  2 times other code ran here\n",
               "but the details tell about it");
}

void test_looks(const fs::path &folder)
{
    const fs::path path = folder / "looks.rxt";
    Recorder recorder(path);
    recorder.call({1, 'A', first_action, 0x3fc00000});
    recorder.finish();
    Desk desk(path);
    desk.program.text.sites.clear();
    const auto add =
        [&](uint64_t offset, const std::string &place, NumberLook::Kind kind, bool is_signed)
    {
        desk.program.add_site(Site::Kind::value, uint32_t(desk.program.text.sites.size()) + 1,
                              offset, "", true, place);
        desk.program.text.sites.back().look = {kind, is_signed};
    };
    using Kind = NumberLook::Kind;
    add(0x1000, "edi", Kind::number, true);
    add(0x1000, "dil", Kind::character, true);
    add(0x1000, "rdx", Kind::address, false);
    add(0x1000, "rdi", Kind::address, false);
    add(0x1000, "rdx", Kind::number, true);
    add(0x1018, "eax", Kind::floating, true);
    add(0x1018, "rax", Kind::floating, true);
    add(0x1018, "eax", Kind::character, false);
    add(0x1016, "rax", Kind::address, false);
    add(0x101a, "write-address", Kind::number, true);
    // An address without a name is left out, and a large number can be one.
    check_text(desk.show(R"("mode":"standard")"),
               "0: entered 1 time\n"
               "1: 65\n"
               "2: 65 'A'\n"
               "3: first_action\n"
               "5: first_action\n"
               "6: 1.5\n"
               "7: 5.28427e-315\n"
               "8: 1069547520\n"
               "9: 0\n",
               "how numbers look");
    check_text(desk.details(R"("mode":"standard")", 4) + desk.details(R"("mode":"standard")", 10),
               "rdi before the instruction at 0x11000: always the same value, #1\n"
               u8"  0x41 \u00d7 1, first #1\n"
               "write-address before the instruction at 0x1101a: always the same value, #10\n"
               u8"  0x12000 \u00d7 1, first #10\n",
               "what is left out");
}

void test_missing(const fs::path &folder)
{
    const fs::path path = folder / "missing.rxt";
    using rxt::Capability;
    Recorder recorder(path, {Capability::registers, Capability::writes, Capability::reads});
    recorder.call({1, 9, first_action, 1});
    recorder.finish();
    Desk desk(path);
    check_text(desk.show(R"("mode":"standard")"),
               "0: entered 1 time\n"
               u8"2: True 1 \u00b7 False 0\n"
               u8"6: 1 call \u2192 first_action\n",
               "a recording without values");
    check_text(desk.details(R"("mode":"standard")", 3),
               "result, eax after the instruction at 0x11011: the recording has no registers\n",
               "why there is no value");
    const Value settings = desk.ask("annotations", R"({"mode":"standard"})");
    check_text(get(settings, "missing"),
               R"(["the recording does not have what is read",)"
               R"("the recording does not have what is written","the recording has no registers",)"
               R"("the recording has no vector registers"])",
               "why some notes are missing");
}

void test_settings(const fs::path &folder)
{
    const fs::path path = folder / "settings.rxt";
    Recorder recorder(path);
    recorder.call({1, 9, first_action, 1});
    recorder.finish();
    Desk desk(path);
    const auto show = [&](const Value &answer)
    {
        const Value *error = answer.find("error");
        return error ? get(*error, "code")
                     : get(answer, "mode") + get(answer, "event") + get(answer, "recording") +
                           get(answer, "problem");
    };
    check_text(show(desk.ask("annotations")), "\"off\"nullnullnull", "at first there are none");
    const uint64_t version = desk.session.notes().version;
    check_text(show(desk.ask("annotations", R"({"mode":"minimal"})")), "\"minimal\"null1null",
               "a mode");
    check_text(show(desk.ask("annotations", R"({"mode":"historical","event":3})")),
               "\"historical\"31null", "an event");
    check_text(show(desk.ask("annotations", R"({"event":4})")), "\"historical\"41null",
               "another event");
    check_text(show(desk.ask("annotations", R"({"event":4000})")), "\"invalid\"",
               "an event that is missing");
    check_text(show(desk.ask("annotations")), "\"historical\"41null", "it stays as it was");
    check_text(show(desk.ask("annotations", R"({"mode":"standard"})")), "\"standard\"null1null",
               "the event is forgotten");
    check_text(show(desk.ask("annotations", R"({"event":4})")), "\"invalid\"",
               "an event without its mode");
    check_text(show(desk.ask("annotations", R"({"filter":{"address":1}})")), "\"invalid\"",
               "a filter that does not fit");
    check_text(std::to_string(desk.session.notes().version - version), "4",
               "each change makes the text old");
    desk.ask("detach", "", "", 1);
    check_text(show(desk.ask("annotations")),
               "\"standard\"nullnull{\"code\":\"no-recording\",\"message\":\"no recording is "
               "attached\"}",
               "without a recording there is a reason");
    check_text(show(desk.ask("annotations", R"({"mode":"off"})")), "\"off\"nullnullnull",
               "none again");
}

void test_variables(const fs::path &folder)
{
    const fs::path path = folder / "variables.rxt";
    Recorder recorder(path);
    recorder.call({1, 9, first_action, 1});
    recorder.finish();
    Desk desk(path);
    check_text(get(desk.ask("variables", R"({"function":"0x11000"})"), "rows"),
               R"([{"name":"saved","type":"int","location":"ecx","argument":false,"look":"number",)"
               R"("signed":true,"address_taken":true,)"
               R"("definitions":[{"address":"0x11018","line":6,"of":"ecx:after",)"
               R"("problem":null},{"address":"0x11018","line":7,"of":null,"problem":"a reason"}]},)"
               R"({"name":"wide","type":"double","location":null,"argument":false,)"
               R"("look":"floating","signed":false,"address_taken":false,)"
               R"("definitions":[{"address":"0x11018","line":6,)"
               R"("of":"xmm0:after","problem":"the recording does not have the register )"
               R"(\"xmm0\""}]}])",
               "the variables of a function");
}
} // namespace

int main()
{
    std::error_code failure;
    const fs::path folder = fs::temp_directory_path() / "chernobog-trace-notes";
    fs::create_directories(folder, failure);
    test_modes(folder);
    test_other_code(folder);
    test_looks(folder);
    test_missing(folder);
    test_settings(folder);
    test_variables(folder);
    fs::remove_all(folder, failure);
    if (!failures)
        std::printf("trace note tests passed\n");
    return failures != 0;
}
