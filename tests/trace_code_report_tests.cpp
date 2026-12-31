// Code that a program made or changed as scripts and windows see it. The recording is
// unpack.rxt of the fixtures, and unpack.c is its program.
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

    Program()
    {
        image.format = rxt::ImageFormat::elf;
        image.name = "unpack";
        image.digest = {0x90, 0xb1, 0x99, 0xd8, 0xe6, 0x47, 0xcd, 0x56, 0x17, 0x45, 0xcd,
                        0xc2, 0x9b, 0xeb, 0xa4, 0x22, 0xd9, 0x24, 0x80, 0xb2, 0xd3, 0xa6,
                        0x6b, 0x6a, 0xe6, 0xda, 0xe9, 0x7f, 0xfe, 0xca, 0x97, 0x4b};
        image.isas = {rxt::Isa::x86_64};
        image.base = 0x10000;
        image.size = 0x2000;
    }
    // Only the code that changes itself later.
    DatabaseCode read(uint64_t address, size_t size) override
    {
        DatabaseCode code{std::vector<uint8_t>(size), std::vector<bool>(size),
                          std::vector<bool>(size)};
        constexpr uint8_t own[] = {0xb8, 5, 0, 0, 0, 0xc3};
        for (size_t at = 0; at < size; ++at)
            if (address + at >= 0x11320 && address + at < 0x11320 + sizeof own)
            {
                code.bytes[at] = own[address + at - 0x11320];
                code.is_known[at] = true;
            }
        return code;
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
    std::string name(uint64_t) override { return ""; }
    std::optional<uint64_t> find(const std::string &) override { return std::nullopt; }
    std::optional<Prototype> prototype(uint64_t) override { return std::nullopt; }
};

class Desk
{
  public:
    explicit Desk(const fs::path &root)
        : session_("/unpack.i64", program.image,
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
        const Value answer = ask("code", options);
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
    std::string facts(const std::string &options)
    {
        const Value answer = ask("code", options);
        std::string text;
        for (const char *const name :
             {"count", "instructions", "unplaced", "has_writes", "has_changes"})
            text += (text.empty() ? "" : " ") + answer.find(name)->plain();
        return text;
    }

    Program program;

  private:
    Session session_;
};

void test_rows(Desk &desk)
{
    check_text(desk.rows("", {"address", "bytes", "versions", "executions", "first", "last"}),
               "0x201320 b805000000 2 1 169 169, 0x201320 b806000000 2 1 189 189, "
               "0x7ffff7ffb000 8d4702 1 1 164 164, 0x7ffff7ffb003 c3 1 1 165 165, "
               "0x7ffff7ffd000 8d4701 2 2 49 54, 0x7ffff7ffd000 8d470a 2 1 65 65, "
               "0x7ffff7ffd003 c3 1 3 50 66, 0x7ffff7ffd100 8d4702 1 1 96 96, "
               "0x7ffff7ffd103 c3 1 1 97 97",
               "all code that the program made or changed");
    // Its own code is in the file. Then it writes to it. Nothing shows what wrote the
    // code that it runs at a second address.
    check_text(desk.rows("", {"written_by", "written", "site"}),
               "- - -, instruction 185 0x201314, unknown - -, unknown - -, "
               "instruction 36 0x201306, instruction 61 0x201314, instruction 42 0x201306, "
               "system 94 -, system 94 -",
               "what wrote it");
    check_text(desk.rows(R"({"limit":2})", {"database_address", "database_site", "code", "module",
                                            "offset", "site_module", "site_offset"}),
               "0x11320 - same 0 0x1320 - -, 0x11320 0x11314 different 0 0x1320 0 0x1314; 2",
               "where it is in the database");
    check_text(desk.rows(R"({"from":4,"limit":1})",
                         {"database_address", "database_site", "code", "module", "offset"}),
               "- 0x11306 - - -; 5", "code outside of the program");
    check_text(desk.rows(R"({"address":"0x11320"})", {"code", "database_bytes"}),
               "same -, different b805000000", "what the database has instead");
    check_text(desk.facts(R"({"limit":0})"), "9 9 0 yes yes", "all of them were counted");
}

void test_choices(Desk &desk)
{
    const std::vector<const char *> names = {"address", "bytes"};
    check_text(desk.rows(R"({"changed":true})", names),
               "0x201320 b805000000, 0x201320 b806000000, 0x7ffff7ffd000 8d4701, "
               "0x7ffff7ffd000 8d470a",
               "only code with several versions");
    check_text(desk.rows(R"({"unchanged":true,"address":"0x11320:0x11326"})",
                         {"bytes", "written_by", "executions"}),
               "b805000000 - 1, b806000000 instruction 1, c3 - 2", "one function");
    check_text(desk.rows(R"({"address":"0x11320"})", names),
               "0x201320 b805000000, 0x201320 b806000000", "one instruction of the database");
    check_text(desk.rows(R"({"recorded_address":"0x7ffff7ffd003"})", names), "0x7ffff7ffd003 c3",
               "one address of the recording");
    // Before the program changes its code, there is only one version of it.
    desk.ask("select", R"({"events":"0:60"})");
    check_text(desk.rows("", names), "0x7ffff7ffd000 8d4701, 0x7ffff7ffd003 c3", "what ran first");
    check_text(desk.rows(R"({"changed":true})", names), "", "only in the scope");
    desk.ask("select", R"({"everything":true})");
}

void test_regions(Desk &desk)
{
    check_text(desk.rows(R"({"regions":true})", {"address", "size", "instructions", "entry",
                                                 "versions", "executions", "first", "last"}),
               "0x201320 5 1 0x201320 2 1 169 169, 0x201320 5 1 0x201320 2 1 189 189, "
               "0x7ffff7ffb000 4 2 0x7ffff7ffb000 1 2 164 165, "
               "0x7ffff7ffd000 4 2 0x7ffff7ffd000 2 6 49 66, "
               "0x7ffff7ffd100 4 2 0x7ffff7ffd100 1 2 96 97",
               "code that belongs together");
    check_text(desk.rows(R"({"regions":true,"limit":2})",
                         {"database_address", "database_entry", "written_by", "code"}),
               "0x11320 0x11320 - same, 0x11320 0x11320 instruction different; 2",
               "regions in the database");
    check_text(desk.facts(R"({"regions":true})"), "5 9 0 yes yes", "regions and instructions");
}

void test_mistakes(Desk &desk)
{
    for (const char *const options :
         {R"({"changed":true,"unchanged":true})", R"({"unknown":1})", R"({"from":-1})"})
        check_text(desk.rows(options, {}), "invalid", options);
    check_text(desk.rows(R"({"address":"0x90000"})", {}), "unmapped", "an address of nothing");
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
        desk.ask("import", "", std::string(argv[1]) + "/unpack.rxt");
        check_text(desk.ask("status", R"({"wait":60000})").find("mapping")->plain(), "verified",
                   "the program is known");
        test_rows(desk);
        test_choices(desk);
        test_regions(desk);
        test_mistakes(desk);
    }
    fs::remove_all(root);
    if (!failures)
        std::printf("trace code report tests passed\n");
    return failures != 0;
}
