// Memory from malloc and similar functions as scripts and windows see it. The recording
// is heap.rxt of the fixtures, and heap.c is its program.
#include "trace/json.hpp"
#include "trace/requests.hpp"

#include <cstdio>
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

// ---- Somebody who works with the program ----

class Program : public DatabaseReader
{
  public:
    DatabaseImage image;
    std::map<std::string, uint64_t> names = {{".malloc", 0x11160},
                                             {"free", 0x111c0},
                                             {"calloc", 0x111f0},
                                             {"realloc", 0x11230},
                                             // An import that the program has not got.
                                             {"_Znwm", 0x90000}};

    Program()
    {
        image.format = rxt::ImageFormat::elf;
        image.name = "heap";
        image.digest = {0x99, 0x82, 0x48, 0xfd, 0xfe, 0xe5, 0xbf, 0x85, 0x1a, 0x3b, 0x5d,
                        0x5d, 0xe9, 0x81, 0x09, 0x3f, 0x44, 0x7d, 0x04, 0x41, 0x85, 0x75,
                        0xdf, 0x49, 0x79, 0x44, 0xee, 0xd4, 0x88, 0x8c, 0x33, 0xb3};
        image.isas = {rxt::Isa::x86_64};
        image.base = 0x10000;
        image.size = 0x5000;
    }
    DatabaseCode read(uint64_t, size_t size) override
    {
        return {std::vector<uint8_t>(size), std::vector<bool>(size), std::vector<bool>(size)};
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
    std::string name(uint64_t) override { return ""; }
    std::optional<uint64_t> find(const std::string &name) override
    {
        const auto found = names.find(name);
        return found == names.end() ? std::nullopt : std::optional<uint64_t>(found->second);
    }
    std::optional<Prototype> prototype(uint64_t) override { return std::nullopt; }
};

class Desk
{
  public:
    explicit Desk(const fs::path &root)
        : session_("/heap.i64", program.image,
                   Session::Places{root / "cache", root / "data" / "traces.sqlite"})
    {
    }
    Value ask(const std::string &name, const std::string &options, const std::string &path = "")
    {
        Progress progress;
        return parse_json(answer(session_, program, {name, 0, path, options},
                                 [&](const std::function<void(Progress *)> &work)
                                 { work(&progress); }));
    }
    // The members of all rows of an answer, separated by spaces, or its error.
    std::string rows(const std::string &options, const std::vector<const char *> &names)
    {
        const Value answer = ask("allocations", options);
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

    Program program;

  private:
    Session session_;
};

void test_rows(Desk &desk)
{
    check_text(desk.rows("", {"address", "size", "state", "function", "end_function", "lane"}),
               "0x202610 24 released malloc free 0, 0x202650 100 resized malloc realloc 0, "
               "0x202610 16 allocated malloc - 0, 0x202650 110 resized realloc realloc 0, "
               "0x2026d0 300 released realloc free 0, 0x202810 32 released calloc free 0, "
               "0x2026d0 300 released realloc free 1, 0x2026d0 290 allocated malloc - 1, "
               "0x202610 16 released malloc free 1, 0x202810 1 allocated malloc - 0, "
               "0x2026d0 - released-again - free 0",
               "everything that the program had");
    // Both calls of `drop` end with a jump, and its caller is not the one that matters.
    check_text(desk.rows("", {"database_site", "database_end_site"}),
               "0x112bd 0x112a3, 0x112ca 0x112ef, 0x112df -, 0x112ef 0x112fc, 0x112fc 0x113b2, "
               "0x1130e 0x113aa, 0x112fc 0x1136c, 0x11376 -, 0x112df 0x112a3, 0x113bc -, "
               "- 0x113c4",
               "the calls in the database");
    check_text(desk.rows(R"({"limit":2})", {"from", "until", "call", "site", "site_offset",
                                            "invocation", "end_site_module", "end_invocation"}),
               "27 52 8 0x2012bd 0x12bd 3 0 -, 48 82 29 0x2012ca 0x12ca 4 0 7; 2",
               "events and invocations");

    const Value answer = desk.ask("allocations", R"({"limit":0})");
    check_text(answer.find("count")->plain() + " " + answer.find("bytes")->plain() + " " +
                   answer.find("unplaced")->plain() + " " + answer.find("limited")->plain(),
               "11 1189 0 no", "all of them were counted");
    std::string functions;
    for (const Value &function : *answer.find("functions")->items())
        functions += (functions.empty() ? "" : ", ") + function.find("name")->plain() + " " +
                     function.find("kind")->plain() + " " + function.find("calls")->plain() + " " +
                     function.find("emulated")->plain();
    // Not the calls that these functions make themselves.
    check_text(functions,
               "malloc allocate 6 no, calloc allocate 1 no, realloc resize 3 no, "
               "free release 7 no",
               "how often the program called the functions");
}

void test_choices(Desk &desk)
{
    const std::vector<const char *> names = {"address", "size"};
    check_text(desk.rows(R"({"state":["allocated","released-again"]})", names),
               "0x202610 16, 0x2026d0 290, 0x202810 1, 0x2026d0 -", "states");
    check_text(desk.rows(R"({"function":"realloc"})", names),
               "0x202650 110, 0x2026d0 300, 0x2026d0 300", "one function");
    check_text(desk.rows(R"({"least":290,"state":"allocated"})", names), "0x2026d0 290",
               "large ones");
    check_text(desk.rows(R"({"memory":"0x126b0:0x126d1"})", names),
               "0x202650 100, 0x202650 110, 0x2026d0 300, 0x2026d0 300, 0x2026d0 290, 0x2026d0 -",
               "memory of the database");
    check_text(desk.rows(R"({"recorded_memory":"0x202620"})", names), "0x202610 24",
               "recorded memory");
    check_text(desk.rows(R"({"address":"0x112fc"})", names), "0x2026d0 300, 0x2026d0 300",
               "one call");
    check_text(desk.rows(R"({"lane":1})", names), "0x2026d0 290", "calls of the other process");
    check_text(desk.rows(R"({"from":9,"limit":1})", names), "0x202810 1; 10", "a part of the list");
    desk.ask("select", R"({"events":"50:900"})");
    check_text(desk.rows("", names),
               "0x202610 16, 0x202650 110, 0x2026d0 300, 0x202810 32, 0x2026d0 300, 0x202610 16",
               "only in the scope");
    desk.ask("select", R"({"everything":true})");
}

void test_events(Desk &desk)
{
    const std::vector<const char *> names = {"address", "size", "inherited"};
    check_text(desk.rows(R"({"event":26})", names), "", "before the first one is there");
    check_text(desk.rows(R"({"event":27})", names), "0x202610 24 no", "where it is found");
    check_text(desk.rows(R"({"event":900})", names),
               "0x202610 16 no, 0x2026d0 300 no, 0x202810 32 no", "before the program is forked");
    check_text(desk.rows(R"({"event":950})", names), "0x202610 16 yes, 0x202810 32 yes",
               "what the other process has from the first one");
    check_text(desk.rows(R"({"event":988})", names), "0x2026d0 290 no, 0x202810 32 yes",
               "what it has at its end");
    // It runs later, and the other process has its own memory.
    check_text(desk.rows(R"({"event":1000})", names), "0x202610 16 no, 0x2026d0 300 no",
               "what the first process still has");

    const std::vector<const char *> owner = {"address", "size",  "there",
                                             "offset",  "state", "inherited"};
    check_text(desk.rows(R"({"event":30,"owner_of":"0x12615"})", owner),
               "0x202610 24 yes 5 released no", "an address of the database");
    check_text(desk.rows(R"({"event":60,"recorded_owner_of":"0x202627"})", owner),
               "0x202610 24 no 23 released no", "what was there before");
    check_text(desk.rows(R"({"event":60,"recorded_owner_of":"0x202628"})", owner), "",
               "behind the end");
    check_text(desk.rows(R"({"event":950,"recorded_owner_of":"0x2026d0"})", owner),
               "0x2026d0 300 no 0 released yes", "what the other process released");
    check_text(desk.rows(R"({"event":950,"recorded_owner_of":"0x202811"})", owner),
               "0x202810 32 yes 1 allocated yes", "what it does not release");
    check_text(desk.rows(R"({"event":1050,"recorded_owner_of":"0x2026d0"})", owner),
               "0x2026d0 300 no 0 released no", "after the mistake");
}

void test_other_questions(Desk &desk)
{
    for (const char *const options :
         {R"({"owner_of":"0x12610"})", R"({"event":1054})", R"({"state":"lost"})",
          R"({"event":9,"owner_of":"0x12610","recorded_owner_of":"0x202610"})",
          R"({"event":9,"owner_of":"0x12610","limit":2})", R"({"unknown":1})"})
        check_text(desk.rows(options, {}), "invalid", options);
    check_text(desk.rows(R"({"event":30,"owner_of":"0x90000"})", {}), "unmapped",
               "an address of nothing");
    // The names decide.
    desk.program.names = {{"malloc", 0x11160}};
    check_text(desk.rows(R"({"event":900})", {"address", "size"}),
               "0x202650 100, 0x202610 16, 0x2026d0 300, 0x202810 32", "without a release");
    check_text(desk.rows(R"({"state":"replaced"})", {"address", "until"}),
               "0x202610 63, "
               "0x202810 1021",
               "something else was allocated there");
    desk.program.names.clear();
    check_text(desk.rows("", {"address"}), "", "without the functions");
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
        desk.ask("import", "", std::string(argv[1]) + "/heap.rxt");
        check_text(desk.ask("status", R"({"wait":60000})").find("mapping")->plain(), "ambiguous",
                   "the program ran in two processes");
        check_text(desk.rows(R"({"memory":"0x12610"})", {}), "ambiguous", "a place in one of them");
        desk.ask("select", R"({"all_spaces":true})");
        check_text(desk.ask("status", "").find("mapping")->plain(), "verified",
                   "the program is known");
        test_rows(desk);
        test_choices(desk);
        test_events(desk);
        test_other_questions(desk);
    }
    fs::remove_all(root);
    if (!failures)
        std::printf("trace allocation report tests passed\n");
    return failures != 0;
}
