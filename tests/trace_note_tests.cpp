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
    explicit Recorder(const fs::path &path, const std::vector<rxt::Capability> &missing = {},
                      uint64_t base = recorded_base, uint32_t chunk_instructions = 16)
        : base_(base), out_(path, std::ios::binary | std::ios::trunc),
          file_(
              [this](Bytes bytes)
              {
                  out_.write(reinterpret_cast<const char *>(bytes.data),
                             std::streamsize(bytes.size));
              },
              make_config(missing, chunk_instructions)),
          lane_((file_.add_lane(), file_), "", 1)
    {
        Output process;
        process.varint(102);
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
    }

    // Up to the first jump, about which only the next instruction can tell more.
    void enter(const Call &call)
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
    }
    void call(const Call &call)
    {
        enter(call);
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
        if (call.action - base_ < 0x4000)
            run(call.action - base_);
        else
            run_at(call.action, {0xc3});
        lane_.change(rcx, uint64_t(uint32_t(call.returned)));
        run(0x1018);
        lane_.access(true, base_ + 0x2000, 4, uint32_t(call.returned));
        run(0x101a);
        run(0x1020);
        run_at(caller + 5, {0x90});
    }
    // Other code runs at an offset.
    void patch(uint64_t offset) { run_at(base_ + offset, {0x91}); }
    void finish(rxt::EndReason reason = rxt::EndReason::completed)
    {
        lane_.finish(reason, "",
                     reason == rxt::EndReason::completed ? std::optional<uint64_t>(0)
                                                         : std::nullopt);
        file_.finish();
        out_.close();
    }

  private:
    static rxt::Config make_config(const std::vector<rxt::Capability> &missing,
                                   uint32_t chunk_instructions)
    {
        using rxt::Capability;
        rxt::Config config;
        for (const Capability capability :
             {Capability::instruction_bytes, Capability::registers, Capability::reads,
              Capability::writes, Capability::external_registers, Capability::modules,
              Capability::transitions, Capability::outcomes})
            if (std::find(missing.begin(), missing.end(), capability) == missing.end())
                config.capabilities |= uint64_t(capability);
        config.chunk_instructions = chunk_instructions;
        for (const char *const name : {"rax", "rcx", "rdx", "rdi"})
            config.architecture.add(name, rxt::RegisterClass::scalar, 64);
        return config;
    }
    void run(uint64_t offset)
    {
        for (const Code &code : function_code())
            if (code.offset == offset)
                run_at(base_ + offset, code.bytes);
    }
    void run_at(uint64_t address, const std::vector<uint8_t> &bytes)
    {
        lane_.instruction(lane_.site(address, 64, {bytes.data(), bytes.size()}));
    }

    const uint64_t base_;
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
        add(recording);
    }
    void add(const fs::path &recording, const std::string &tag = "")
    {
        const Value added = ask("import", "", recording.u8string());
        const Value *const number = added.find("recording");
        if (!number)
        {
            check_text(added.json(), "", "importing " + recording.filename().u8string());
            return;
        }
        ask("status", R"({"wait":60000})", "", *number->get_number());
        if (!tag.empty())
            ask("describe", R"({"tags":[")" + tag + "\"]}", "", *number->get_number());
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

constexpr uint64_t other_base = 0x7f0000000000;

// Records calls whose actions are those of `recorded_base`.
void record(const fs::path &path, uint64_t base, const std::vector<Call> &calls,
            const std::vector<rxt::Capability> &missing = {},
            rxt::EndReason reason = rxt::EndReason::completed)
{
    Recorder recorder(path, missing, base);
    for (Call call : calls)
    {
        if (call.action != foreign)
            call.action += base - recorded_base;
        recorder.call(call);
    }
    recorder.finish(reason);
}

void test_differences(const fs::path &folder)
{
    const std::vector<Call> few = {
        {1, 0, first_action, 40000}, {1, 3, first_action, -1}, {1, 9, first_action, 7}};
    record(folder / "a.rxt", recorded_base, all_calls());
    record(folder / "b.rxt", other_base, few);
    record(folder / "again.rxt", other_base + 0x10000, all_calls());
    std::vector<Call> twice = few;
    twice.insert(twice.end(), few.begin(), few.end());
    record(folder / "twice.rxt", other_base, twice);
    Desk desk(folder / "a.rxt");
    desk.add(folder / "b.rxt", "small");
    desk.add(folder / "again.rxt");
    desk.add(folder / "twice.rxt", "small");

    const std::string mode = R"("mode":"differential",)";
    const auto show = [&](const std::string &options) { return desk.show(mode + options); };
    const auto details = [&](const std::string &options, uint64_t line)
    { return desk.details(mode + options, line); };
    check_text(show(R"("against":2)"),
               u8"0: A entered 6 times \u00b7 B 3 times; count A -2\u20139 \u00b7 B {0, 3, 9}\n"
               u8"2: A 50.0% true \u00b7 B 33.3% true\n"
               u8"6: A 6 calls \u2192 {first_action, 0x11200, code outside of modules} \u00b7 B 3 "
               u8"calls \u2192 first_action; returned A -1\u201340000 \u00b7 B {-1, 7, 40000}\n"
               u8"7: A -1\u201340000 \u00b7 B {-1, 7, 40000}\n",
               "what differs");
    check_text(show(R"("against":3)"), "0: no difference\n", "the same at other addresses");
    check_text(show(R"("against":4)"),
               u8"0: count A -2\u20139 \u00b7 B {0, 3, 9}\n"
               u8"2: A 50.0% true \u00b7 B 33.3% true\n"
               u8"6: A \u2192 {first_action, 0x11200, code outside of modules} \u00b7 B \u2192 "
               u8"first_action; returned A -1\u201340000 \u00b7 B {-1, 7, 40000}\n"
               u8"7: A -1\u201340000 \u00b7 B {-1, 7, 40000}\n",
               "as many calls, but others");
    check_text(details(R"("against":2)", 0),
               "A: a\n"
               "  entered 6 times, 75,949.4 per million instructions\n"
               "B: b\n"
               "  entered 3 times, 76,923.1 per million instructions\n"
               "count, edi before the instruction at 0x11000: B has fewer values\n"
               u8"  0: A \u00d7 1 (16.7%, first #1), B \u00d7 1 (33.3%, first #1)\n"
               u8"  3: A \u00d7 1 (16.7%, first #13), B \u00d7 1 (33.3%, first #13)\n"
               u8"  7: A \u00d7 1 (16.7%, first #27), B never\n"
               u8"  -2: A \u00d7 1 (16.7%, first #66), B never\n"
               u8"  9: A \u00d7 2 (33.3%, first #40), B \u00d7 1 (33.3%, first #27)\n",
               "what is compared");
    check_text(details(R"("against":2)", 2) + details(R"("against":2)", 6),
               "line at 0x11001:\n"
               "  A: 6 executions, 75,949.4 per million instructions\n"
               "  B: 3 executions, 76,923.1 per million instructions\n"
               "condition at 0x11003:\n"
               "  A: true 3 of 6 times (50.0%)\n"
               "  B: true 1 of 3 times (33.3%)\n"
               "line at 0x11016:\n"
               "  A: 6 executions, 75,949.4 per million instructions\n"
               "  B: 3 executions, 76,923.1 per million instructions\n"
               "action, call at 0x11016:\n"
               "  A: 6 calls, 75,949.4 per million instructions\n"
               "  B: 3 calls, 76,923.1 per million instructions\n"
               u8"  first_action: A \u00d7 4 (66.7%, first #6), B \u00d7 3 (100%, first #6)\n"
               u8"  0x11200: A \u00d7 1 (16.7%, first #33), B never\n"
               u8"  code outside of modules: A \u00d7 1 (16.7%, first #46), B never\n"
               "result, eax before the instruction at 0x11016: the same values, but not equally "
               "often\n"
               u8"  0: A \u00d7 3 (50.0%, first #33), B \u00d7 1 (33.3%, first #33)\n"
               u8"  1: A \u00d7 3 (50.0%, first #6), B \u00d7 2 (66.7%, first #6)\n"
               "returned, eax when the call has returned at 0x11018: B has fewer values\n"
               u8"  5: A \u00d7 1 (16.7%, first #35), B never\n"
               u8"  6: A \u00d7 1 (16.7%, first #48), B never\n"
               u8"  40000: A \u00d7 1 (16.7%, first #8), B \u00d7 1 (33.3%, first #8)\n"
               u8"  -1: A \u00d7 1 (16.7%, first #22), B \u00d7 1 (33.3%, first #22)\n"
               u8"  7: A \u00d7 2 (33.3%, first #61), B \u00d7 1 (33.3%, first #35)\n",
               "all counts and shares");

    // The second one has all calls twice, so that nothing has another share.
    desk.ask("select", "", "", 2);
    check_text(show(R"("against":4)"),
               u8"0: A entered 3 times \u00b7 B 6 times; only frequencies differ\n"
               u8"6: A 3 calls \u00b7 B 6 calls\n",
               "the same, but more often");
    desk.ask("select", "", "", 1);

    // Groups differ when no recording of one is like one of the other.
    check_text(show(R"("with":3,"against":"small")"),
               u8"0: count A -2\u20139 \u00b7 B {0, 3, 9}\n"
               u8"2: A 50.0% true \u00b7 B 33.3% true\n"
               u8"6: A \u2192 {first_action, 0x11200, code outside of modules} \u00b7 B \u2192 "
               u8"first_action; returned A -1\u201340000 \u00b7 B {-1, 7, 40000}\n"
               u8"7: A -1\u201340000 \u00b7 B {-1, 7, 40000}\n",
               "two groups");
    check_text(details(R"("with":3,"against":"small")", 0),
               "A: a, again\n"
               "  entered 6 times, 75,949.4 per million instructions\n"
               "B: b, twice\n"
               u8"  entered 3\u20136 times, 76,923.1 per million instructions\n"
               "count, edi before the instruction at 0x11000: B has fewer values\n"
               u8"  0: A \u00d7 2 (16.7%), B \u00d7 3 (33.3%)\n"
               u8"  3: A \u00d7 2 (16.7%), B \u00d7 3 (33.3%)\n"
               u8"  7: A \u00d7 2 (16.7%), B never\n"
               u8"  -2: A \u00d7 2 (16.7%), B never\n"
               u8"  9: A \u00d7 4 (33.3%), B \u00d7 3 (33.3%)\n",
               "the recordings of groups");
    check_text(show(R"("with":2,"against":[3,4])"), "0: no difference between the groups\n",
               "groups that vary in the same way");

    // Parts of one recording: the first two calls against the others, and two calls.
    check_text(show(R"("against":1,"a_events":"0:26","b_events":"26:")"),
               u8"0: A entered 2 times \u00b7 B 4 times; count A {0, 3} \u00b7 B {-2, 7, 9}\n"
               u8"2: A 0% true \u00b7 B 75.0% true\n"
               "3: only in B: 3 executions\n"
               u8"6: A 2 calls \u2192 first_action \u00b7 B 4 calls \u2192 {first_action, 0x11200, "
               u8"code outside of modules}; result A 1 \u00b7 B {0, 1}; returned A {-1, 40000} "
               u8"\u00b7 B {5, 6, 7}\n"
               u8"7: A {-1, 40000} \u00b7 B {5, 6, 7}\n",
               "parts of a recording");
    // Around them is what called them, and in them is the action.
    check_text(show(R"("against":1,"a_call":2,"b_call":4)"),
               u8"0: count A 0 \u00b7 B 3\n"
               u8"6: returned A 40000 \u00b7 B -1\n"
               u8"7: A 40000 \u00b7 B -1\n",
               "two invocations");

    for (const auto &[options, code] :
         {std::pair(R"("mode":"differential")", "\"invalid\""),
          std::pair(R"("mode":"standard","against":2)", "\"invalid\""),
          std::pair(R"("mode":"differential","against":2,"filter":{"context":1})", "\"invalid\""),
          std::pair(R"("mode":"differential","against":2,"event":3)", "\"invalid\""),
          std::pair(R"("mode":"differential","against":2,"a_call":1000)", "\"invalid\""),
          std::pair(R"("mode":"differential","against":2,"b_lane":5)", "\"invalid\""),
          std::pair(R"("mode":"differential","against":9)", "\"no-recording\""),
          std::pair(R"("mode":"differential","against":"nobody")", "\"no-recording\"")})
        check_text(get(parse_json(desk.show(options)), "code"), code,
                   std::string("refused: ") + options);
    const Value answer =
        desk.ask("notes", R"({"function":"0x11000",)" + mode + R"("with":3,"against":"small"})");
    check_text(get(answer, "a_recordings") + get(answer, "b_recordings"), "[1,3][2,4]",
               "which recordings are compared");
}

void test_difference_settings(const fs::path &folder)
{
    record(folder / "one.rxt", recorded_base, all_calls());
    record(folder / "two.rxt", other_base, all_calls());
    Desk desk(folder / "one.rxt");
    desk.add(folder / "two.rxt");
    const auto show = [&](const std::string &options)
    {
        const Value answer = desk.ask("annotations", options);
        const Value *error = answer.find("error");
        return error
                   ? get(*error, "code")
                   : get(answer, "mode") + get(answer, "recording") + get(answer, "a_recordings") +
                         get(answer, "b_recordings") + get(answer, "problem");
    };
    check_text(show(R"({"mode":"standard"})"), "\"standard\"1nullnullnull", "another mode");
    check_text(show(R"({"mode":"differential"})"), "\"invalid\"", "without another recording");
    check_text(show(R"({"against":2})"), "\"invalid\"", "without the mode");
    check_text(show(R"({"mode":"differential","against":2})"), "\"differential\"1[1][2]null",
               "the mode");
    check_text(show(R"({"filter":{"context":1}})"), "\"invalid\"", "a filter in this mode");
    check_text(show(R"({"against":1,"b_call":1000})"), "\"invalid\"", "a missing part");
    check_text(show(""), "\"differential\"1[1][2]null", "it stays as it was");
    const uint64_t version = desk.session.notes().version;
    check_text(show(R"({"against":1,"a_events":"0:26","b_events":"26:"})"),
               "\"differential\"1[1][1]null", "other sides");
    check_text(std::to_string(desk.session.notes().version - version), "1",
               "a change makes the text old");
    // The parts belong to the sides and are forgotten with them.
    check_text(show(R"({"against":[2]})"), "\"differential\"1[1][2]null", "the first sides again");
    check_text(desk.session.notes().sides.has("a_events") ? "kept" : "forgotten", "forgotten",
               "parts of other sides");
    desk.ask("annotations", R"({"mode":"standard"})", "", 2);
    check_text(show(R"({"filter":{"context":1}})"), "\"standard\"2nullnullnull",
               "a recording that was named");
    check_text(show(R"({"mode":"differential","against":2,"filter":null})"),
               "\"differential\"1[1][2]null", "the active recording again");
    desk.ask("detach", "", "", 2);
    check_text(show(""),
               "\"differential\"nullnullnull{\"code\":\"no-recording\",\"message\":\"there is no "
               "recording 2\"}",
               "a side that was detached");
    check_text(show(R"({"mode":"off"})"), "\"off\"nullnullnullnull", "none");
}

void test_incomplete_differences(const fs::path &folder)
{
    using rxt::Capability;
    using rxt::EndReason;
    record(folder / "full.rxt", recorded_base, all_calls());
    record(folder / "plain.rxt", other_base, all_calls(), {Capability::registers});
    Recorder unfinished(folder / "unfinished.rxt");
    unfinished.enter({1, 9, first_action, 0});
    unfinished.finish(EndReason::cancelled);
    Recorder other(folder / "other.rxt");
    other.patch(0x1100);
    other.patch(0x1001);
    other.finish();
    Desk desk(folder / "full.rxt");
    for (const char *const name : {"plain.rxt", "unfinished.rxt", "other.rxt"})
        desk.add(folder / name);
    const std::string mode = R"("mode":"differential",)";

    check_text(desk.show(mode + R"("against":2)"), "0: no difference\n",
               "what both sides know is the same");
    check_text(desk.details(mode + R"("against":2)", 3),
               "result, eax after the instruction at 0x11011: in B, the recording has no "
               "registers\n",
               "why nothing is compared");
    check_text(desk.show(mode + R"("against":3)"),
               u8"0: A entered 6 times \u00b7 B 1 time; count A -2\u20139 \u00b7 B 9\n"
               "3: only in A: 3 executions\n"
               "5: only in A: 3 executions\n"
               "6: only in A: 6 executions\n"
               "7: only in A: 6 executions\n"
               "8: only in A: 6 executions\n",
               "an execution that was not over");
    check_text(desk.details(mode + R"("against":3)", 2),
               "line at 0x11001:\n"
               "  A: 6 executions, 75,949.4 per million instructions\n"
               "  B: 1 execution, 250,000.0 per million instructions\n"
               "condition at 0x11003:\n"
               "  A: true 3 of 6 times (50.0%)\n"
               "  B: 1 time it is unknown where the jump went\n",
               "a jump whose target is unknown is not another result");
    const std::string about = desk.details(mode + R"("against":3)", 0);
    check_text(about.substr(0, about.find("count,")),
               "A: full\n"
               "  entered 6 times, 75,949.4 per million instructions\n"
               "B: unfinished\n"
               "  entered 1 time, 250,000.0 per million instructions\n"
               "  not everything that ran is recorded, so what is missing can have happened\n",
               "what is missing can have happened");
    check_text(desk.show(mode + R"("against":4)"), "0: only in A: entered 6 times\n",
               "a function that ran on one side");
    check_text(desk.details(mode + R"("against":4)", 2),
               "line at 0x11001:\n"
               "  A: 6 executions, 75,949.4 per million instructions\n"
               "  B: 0 executions, other code ran here\n"
               "condition at 0x11003:\n"
               "  A: true 3 of 6 times (50.0%)\n"
               "  B: not reached\n",
               "other code is not the same line");
    desk.ask("select", "", "", 4);
    check_text(desk.show(mode + R"("against":1)"), "0: only in B: entered 6 times\n",
               "the same from the other side");
    check_text(desk.show(mode + R"("against":4,"a_events":"0:1","b_events":"1:")"),
               "0: not observed\n", "a function that ran on no side");
}

void test_many_values(const fs::path &folder)
{
    const auto add = [&](const std::string &name, int32_t begin, int32_t count,
                         const std::vector<int32_t> &again = {}, int32_t without = 0)
    {
        std::vector<int32_t> values = again;
        for (int32_t value = begin; value < begin + count; ++value)
            if (value != without)
                values.push_back(value);
        Recorder recorder(folder / (name + ".rxt"), {}, recorded_base, 1 << 18);
        for (const int32_t value : values)
            recorder.call({1, value, first_action, 0});
        recorder.finish();
    };
    add("hundred", 1000, 100);
    add("more", 1000, 200);
    add("gap", 1000, 200, {1005}, 1050);
    add("again", 1000, 100, {1005});
    add("open", 1000, 66000);
    add("wider", 1000, 67000);
    Desk desk(folder / "hundred.rxt");
    for (const char *const name : {"more", "gap", "again", "open", "wider"})
        desk.add(folder / (std::string(name) + ".rxt"));

    const auto show = [&](uint64_t side, uint64_t other)
    {
        const std::string options = R"("mode":"differential","against":)" + std::to_string(other);
        desk.ask("select", "", "", side);
        const std::string text = desk.show(options), about = desk.details(options, 0);
        return text.substr(0, text.find('\n') + 1) + about.substr(about.find("count,"));
    };
    const std::string site = "count, edi before the instruction at 0x11000: ";
    check_text(show(1, 2),
               u8"0: A entered 100 times \u00b7 B 200 times; count A 1000\u20131099 \u00b7 B "
               u8"1000\u20131199\n" +
                   site +
                   "B has more values\n"
                   "  A: 100 different values\n"
                   "  B: 200 different values, 100 of them only there\n",
               "more values than anybody lists");
    check_text(show(2, 3),
               u8"0: count A and B 1000\u20131199, but not the same values\n" + site +
                   "B has fewer values\n"
                   "  A: 200 different values, 1 of them only there\n"
                   "  B: 199 different values\n",
               "other values between the same ones");
    check_text(show(1, 4),
               u8"0: A entered 100 times \u00b7 B 101 times; only frequencies differ\n" + site +
                   "the same values, but not equally often\n"
                   "  A: 100 different values\n"
                   "  B: 100 different values\n",
               "other frequencies are not other values");
    check_text(show(5, 6),
               u8"0: A entered 66,000 times \u00b7 B 67,000 times; count A 1000\u201366999 \u00b7 "
               u8"B 1000\u201367999\n" +
                   site + "more than 65,536 different values, which are not compared\n",
               "values that nobody compares");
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

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: %s DIRECTORY\n", argv[0]);
        return 2;
    }
    std::error_code failure;
    const fs::path folder = fs::path(argv[1]) / "trace-notes";
    fs::create_directories(folder, failure);
    test_modes(folder);
    test_other_code(folder);
    test_looks(folder);
    test_missing(folder);
    test_settings(folder);
    test_differences(folder);
    test_difference_settings(folder);
    test_incomplete_differences(folder);
    test_many_values(folder);
    test_variables(folder);
    fs::remove_all(folder, failure);
    if (!failures)
        std::printf("trace note tests passed\n");
    return failures != 0;
}
