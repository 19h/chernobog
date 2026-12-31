// Differences between recordings as scripts and windows see them. The recordings are
// pair-a.rxt and pair-b.rxt of the fixtures, and pair.c is their program.
#include "trace/json.hpp"
#include "trace/requests.hpp"

#include <cstdio>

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

// ---- Somebody who works with the program ----

class Program : public DatabaseReader
{
  public:
    DatabaseImage image;
    // Whether the types of functions are known.
    bool has_types = true;

    Program()
    {
        image.format = rxt::ImageFormat::elf;
        image.name = "pair";
        image.digest = {0x5f, 0x97, 0x34, 0x9e, 0xd8, 0x86, 0x98, 0x69, 0x11, 0x37, 0xd3,
                        0x5b, 0x08, 0x91, 0x1f, 0xaa, 0x11, 0x90, 0x6e, 0x6f, 0xd0, 0x5d,
                        0x5b, 0xa4, 0x9c, 0x5a, 0xf7, 0xb5, 0x1f, 0x11, 0x37, 0x6a};
        image.isas = {rxt::Isa::x86_64};
        // It was recorded somewhere else.
        image.base = 0x10000;
        image.size = 0x3000;
    }
    DatabaseCode read(uint64_t, size_t size) override
    {
        return {std::vector<uint8_t>(size), std::vector<bool>(size), std::vector<bool>(size)};
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
    std::string name(uint64_t address) override { return address == 0x123b0 ? "message" : ""; }
    std::optional<Prototype> prototype(uint64_t address) override
    {
        NumberLook number, pointer;
        number.is_signed = true;
        pointer.kind = NumberLook::Kind::address;
        const Parameter result{"", "int", number, 4, "eax", {}};
        if (!has_types)
            return std::nullopt;
        if (address == 0x11200)
            return Prototype{{{"buffer", "const char *", pointer, 8, "rdi", {}},
                              {"count", "int", number, 4, "esi", {}}},
                             result,
                             false};
        if (address == 0x112b0)
            return Prototype{{{"text", "const char *", pointer, 8, "rdi", {}},
                              {"result", "int", number, 4, "esi", {}}},
                             std::nullopt,
                             false};
        if (address == 0x11270)
            return Prototype{{{"buffer", "const char *", pointer, 8, "rdi", {}}}, result, false};
        return std::nullopt;
    }
};

class Desk
{
  public:
    explicit Desk(const fs::path &root)
        : session_("/pair.i64", program.image,
                   Session::Places{root / "cache", root / "data" / "traces.sqlite"})
    {
    }
    Value ask(const std::string &name, uint64_t recording = 0, const std::string &options = "",
              const std::string &path = "")
    {
        Progress progress;
        return parse_json(answer(session_, program, {name, recording, path, options},
                                 [&](const std::function<void(Progress *)> &work)
                                 {
                                     ++works;
                                     work(&progress);
                                 }));
    }
    // Members of all rows of a comparison, or its error. "a.b" is the member b of all items
    // of the list a.
    std::string rows(const std::string &options, const std::vector<std::string> &names,
                     uint64_t recording = 1)
    {
        const Value answer = ask("compare", recording, options);
        const Value *const list = answer.find("rows");
        if (!list)
            return answer.find("error") ? answer.find("error")->find("code")->plain()
                                        : answer.json();
        std::string text;
        for (const Value &row : *list->items())
        {
            text += text.empty() ? "" : ", ";
            for (const std::string &name : names)
            {
                text += &name == &names.front() ? "" : " ";
                const size_t dot = name.find('.');
                if (dot == std::string::npos)
                {
                    text += show(row.find(name));
                    continue;
                }
                std::string items;
                for (const Value &item : *row.find(name.substr(0, dot))->items())
                    items += (items.empty() ? "" : "|") + show(item.find(name.substr(dot + 1)));
                text += '[' + items + ']';
            }
        }
        const Value *const next = answer.find("next");
        return text + (next && !next->is_missing() ? "; " + next->plain() : "");
    }
    std::string fact(const std::string &options, const std::string &name, uint64_t recording = 1)
    {
        const Value answer = ask("compare", recording, options);
        return show(answer.find(name));
    }
    static std::string show(const Value *value) { return value ? value->plain() : "nothing"; }

    Program program;
    // How often something was done in another thread.
    int works = 0;

  private:
    Session session_;
};

void test_summary(Desk &desk)
{
    const std::string options = R"({"against":2})";
    check_text(desk.fact(options, "a"), "parts=1 instructions=619 complete=yes", "side A");
    check_text(desk.fact(options, "b_recordings"), "2", "the recordings of side B");
    check_text(desk.fact(options, "branches"),
               "same=3 varies=0 more=3 less=4 only_a=0 only_b=0 other=0", "branches");
    const Value answer = desk.ask("compare", 1, options);
    const Value &divergence = *answer.find("path")->find("divergence");
    check_text(divergence.find("database_address")->plain(), "0x111f9",
               "where the executions part in the database");
    // Only what the functions really have: two arguments and a result of process(), the
    // argument and the result of inspect(), and two arguments of report(). Three others have
    // four places and a result, and run() does not return.
    check_text(desk.fact(R"({"against":2,"show":"values","all":true,"limit":0})", "count"), "26",
               "how many values are compared");
}

void test_tables(Desk &desk)
{
    check_text(desk.rows(R"({"against":2,"show":"branches","address":"0x11283"})",
                         {"database_address", "change", "a_passed", "b_taken", "b_passed"}),
               "0x11283 more 3 1 3", "a branch of the program");
    check_text(desk.rows(R"({"against":2,"show":"branches","offset":"0x1283","image":0})",
                         {"database_address"}),
               "0x11283", "a branch of an image");
    check_text(desk.rows(R"({"against":2,"show":"calls","address":"0x1124c"})",
                         {"database_address", "database_target", "a_calls", "b_calls"}),
               "0x1124c 0x111d0 5 4, 0x1124c 0x111d8 8 4", "what an instruction called");
    check_text(desk.rows(R"({"against":2,"show":"memory","address":"0x123a8"})",
                         {"database_address", "change", "values.value", "values.b_event"}),
               "0x123a8 only-b [0x0|0x1] [80|80]", "a global variable");
    check_text(desk.rows(R"({"against":2,"show":"strings","limit":2})", {"change", "text"}),
               "only-b another text, only-a first text; 2", "texts");
    check_text(desk.rows(R"({"against":2,"show":"consensus","address":"0x11283"})",
                         {"what", "standing", "values", "parameter"}),
               "branch variable passed -", "whether both agree about a branch");
    check_text(desk.rows(R"({"against":2,"show":"images"})", {"name", "match", "program"}),
               "pair - yes", "images");
    check_text(desk.rows(R"({"against":2,"show":"path","limit":1})",
                         {"kind", "database_address", "a_event", "b_event", "b_count"}),
               "added 0x111f9 65 65 8; 1", "the path");
}

void test_values(Desk &desk)
{
    const std::vector<std::string> names = {"what",   "parameter",   "type",     "place",
                                            "change", "values.text", "values.a", "values.b"};
    // process() got ten and three characters, and then three, two and three. It has no other
    // arguments, although there was something in the registers for them.
    check_text(desk.rows(R"({"against":2,"show":"values","all":true,"address":"0x11200"})", names),
               "argument buffer const char * rdi same [memory] [2] [3], "
               "argument count int esi other [10|2|3] [1|0|1] [0|1|2], "
               "result - int eax other [3991461|201|1129|490] [1|0|0|1] [0|1|1|1]",
               "values with types");
    // It gives nothing back. Without a type, it could.
    check_text(desk.rows(R"({"against":2,"show":"values","all":true,"address":"0x112b0"})",
                         {"parameter", "change", "values.text"}),
               "text same [memory], result more [0|2|1]", "a function without a result");
    desk.program.has_types = false;
    check_text(desk.rows(R"({"against":2,"show":"values","all":true,"address":"0x112b0"})",
                         {"what", "number", "parameter", "place"}),
               "argument 1 - rdi, argument 2 - rsi, argument 3 - rdx, argument 4 - rcx, "
               "result - - rax",
               "a function whose type is not known");
    desk.program.has_types = true;
    // An address of the program has its name.
    check_text(desk.rows(R"({"against":2,"show":"values","address":"0x111e0"})",
                         {"number", "change", "values.value", "values.database_address"}),
               "2 shares [pair+0x23b0|0x0] [0x123b0|nothing], 3 other [0x12|0xa|0x14|0x0|0xb] "
               "[nothing|nothing|nothing|nothing|nothing], 4 shares [pair+0x1334|0x0] "
               "[0x11334|nothing], - other [0x0|0xa|0x2|0xc|0x3] "
               "[nothing|nothing|nothing|nothing|nothing]",
               "addresses among the values");
}

void test_sides(Desk &desk)
{
    // Tags are groups. The first recording is always on side A.
    desk.ask("describe", 1, R"({"name":"one","tags":["all","good"]})");
    desk.ask("describe", 2, R"({"name":"two","tags":["all"]})");
    check_text(desk.fact(R"({"against":"all"})", "b_recordings"), "1; 2", "a group");
    check_text(desk.fact(R"({"against":"two","with":"all"})", "a_recordings"), "1; 2",
               "a group on side A");
    check_text(desk.fact(R"({"against":["two","1"]})", "b_recordings"), "2; 1",
               "names and numbers");
    check_text(desk.rows(R"({"against":"all","show":"branches","all":true,"address":"0x11283"})",
                         {"change", "b_parts", "b_least", "b_most"}),
               "varies 2 3 4", "a recording in its own group");
    check_text(desk.rows(R"({"against":"nobody"})", {}), "no-recording", "an unknown name");
    check_text(desk.rows(R"({"against":3})", {}), "no-recording", "an unknown number");
    desk.ask("describe", 1, R"({"name":"two"})");
    check_text(desk.rows(R"({"against":"two"})", {}), "invalid", "a name of several recordings");
    desk.ask("describe", 1, R"({"name":"one"})");
    check_text(desk.rows("", {}), "invalid", "nothing to compare with");
    // Two calls of inspect("abc").
    check_text(desk.fact(R"({"against":2,"a_call":17,"b_call":6})", "a"),
               "parts=1 instructions=99 complete=yes", "one call");
    check_text(desk.rows(R"({"against":2,"a_call":17,"a_events":"0:9"})", {}), "invalid",
               "a call and events");
    check_text(desk.rows(R"({"against":2,"a_call":9999})", {}), "invalid", "a call of nothing");
    // Two parts of the same recording.
    check_text(desk.fact(R"({"against":1,"a_events":"0:50","b_events":"50:"})", "b"),
               "parts=1 instructions=569 complete=yes", "the rest of the same recording");
    // What the user looks at counts, unless everything is wanted.
    desk.ask("select", 1, R"({"events":"0:100"})");
    check_text(desk.fact(R"({"against":2})", "a"), "parts=1 instructions=100 complete=yes",
               "the scope of a recording");
    check_text(desk.fact(R"({"against":2,"everything":true})", "a"),
               "parts=1 instructions=619 complete=yes", "without its scope");
    desk.ask("select", 1, R"({"everything":true})");
}

void test_mistakes(Desk &desk)
{
    for (const char *const options :
         {R"({"against":2,"show":"nonsense"})", R"({"against":2,"unknown":1})",
          R"({"against":2,"show":"strings","address":"0x11000"})",
          R"({"against":2,"show":"code","address":"0x11000","image":0})",
          R"({"against":2,"show":"calls","ranges":true})", R"({"against":true})"})
        check_text(desk.rows(options, {}), "invalid", options);
    check_text(desk.rows(R"({"against":2,"show":"code","address":"0x9000"})", {}), "unmapped",
               "an address in front of the program");
}

void test_memory(Desk &desk)
{
    // The second table of the same comparison needs no new one, and a recording that is
    // detached is not kept by it.
    const std::string options = R"({"against":2,"show":"code"})";
    const std::string found = desk.rows(options, {"offset"});
    check_text(desk.rows(options, {"offset"}), found, "the same question again");
    desk.ask("detach", 2);
    check_text(desk.rows(options, {}), "no-recording", "a recording that was detached");
}
} // namespace

int main(int argc, char **argv)
{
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
        for (const char *const name : {"/pair-a.rxt", "/pair-b.rxt"})
            desk.ask("import", 0, "", std::string(argv[1]) + name);
        for (const uint64_t number : {1, 2})
            check_text(desk.ask("status", number, R"({"wait":60000})").find("mapping")->plain(),
                       "verified", "the program is known");
        test_summary(desk);
        test_tables(desk);
        test_values(desk);
        test_sides(desk);
        test_mistakes(desk);
        test_memory(desk);
    }
    fs::remove_all(root);
    if (!failures)
        std::printf("trace comparison report tests passed\n");
    return failures != 0;
}
