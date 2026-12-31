// What scripts and windows get when they compare recordings with claims, and how claims of
// analyses are kept. The recordings are pair-a.rxt and pair-b.rxt of the fixtures, and pair.c is
// their program.
#include "trace/json.hpp"
#include "trace/ledger.hpp"
#include "trace/requests.hpp"

#include <algorithm>
#include <cstdio>
#include <map>

using namespace chernobog::trace;
namespace fs = std::filesystem;

namespace
{
int failures = 0;

void check(bool is_right, const std::string &description)
{
    if (is_right)
        return;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
}
void check_text(const std::string &found, const std::string &wanted, const std::string &description)
{
    if (found == wanted)
        return;
    std::fprintf(stderr, "FAIL: %s\n  found  %s\n  wanted %s\n", description.c_str(), found.c_str(),
                 wanted.c_str());
    ++failures;
}

// ---- Claims of analyses ----

Claim make_claim(Claim::Kind kind, uint64_t address, std::vector<uint64_t> values = {},
                 const std::string &source = "test")
{
    Claim claim;
    claim.kind = kind;
    claim.address = address;
    claim.values = std::move(values);
    claim.source = source;
    return claim;
}
Claim make_flow(uint64_t address, std::vector<uint64_t> values, const std::string &source = "test")
{
    Claim claim = make_claim(Claim::Kind::flow, address, std::move(values), source);
    claim.has_addresses = true;
    return claim;
}
Claim make_memory(uint64_t address, std::vector<uint8_t> bytes)
{
    Claim claim = make_claim(Claim::Kind::memory, address);
    claim.bytes = std::move(bytes);
    return claim;
}

// The functions and addresses of what is there.
std::string list(const ClaimCollection &collection)
{
    std::string text;
    for (const Claim &claim : collection.claims)
    {
        char entry[64];
        std::snprintf(entry, sizeof(entry), "%s%s %x in %x", text.empty() ? "" : ", ",
                      name_of(claim.kind), unsigned(*claim.address), unsigned(*claim.function));
        text += entry;
    }
    return text + (collection.is_complete ? "" : " and more");
}

void test_ledger()
{
    ClaimLedger ledger;
    check_text(list(ledger.find({})), "", "nobody has claimed anything");
    check(!ledger.has(0x100), "nobody has looked at the function");
    ledger.begin(0x100);
    ledger.begin(0x200);
    check(ledger.has(0x100), "somebody has looked at the function");
    ledger.add(0x100, make_flow(0x110, {0x120}));
    ledger.add(0x100, make_flow(0x110, {0x120}));
    check_text(list(ledger.find({})), "flow 110 in 100", "the same claim again");
    ledger.add(0x100, make_flow(0x110, {0x130}));
    ledger.add(0x100, make_flow(0x110, {0x120}, "another test"));
    check_text(list(ledger.find({})), "flow 110 in 100, flow 110 in 100, flow 110 in 100",
               "another value, and another analysis");

    // The term of an instruction gets simpler with every step.
    Claim term = make_claim(Claim::Kind::equal, 0x118);
    term.place = "eax:after";
    ledger.add(0x200, term);
    term.detail = "simpler";
    ledger.add(0x200, term);
    const ClaimCollection terms = ledger.find({0x200});
    check(terms.claims.size() == 1 && terms.claims[0].detail == "simpler",
          "only the last term of an instruction is there");

    // Several instructions use the same memory.
    Claim memory = make_memory(0x5000, {1});
    for (const uint64_t use : {0x210, 0x220, 0x210})
    {
        memory.uses = {use};
        ledger.add(0x300, memory);
    }
    const ClaimCollection used = ledger.find({0x300});
    check(used.claims.size() == 1, "one claim about the memory");
    std::vector<uint64_t> uses = used.claims[0].uses;
    std::sort(uses.begin(), uses.end());
    check(uses == std::vector<uint64_t>{0x210, 0x220}, "every use of the memory");
    ledger.forget({0x5000, 0x5000});

    // Another look.
    ledger.add_lasting(0x100, make_memory(0x3000, {1, 2, 3, 4}));
    ledger.begin(0x100);
    check_text(list(ledger.find({0x100})), "memory 3000 in 100", "what is not found again stays");
    ledger.specialize(0x100);
    ledger.add(0x100, make_flow(0x110, {0x120}));
    ledger.add(0x100, make_memory(0x4000, {1}));
    check_text(list(ledger.find({0x100})), "memory 3000 in 100, memory 4000 in 100",
               "copies of code say nothing about the instruction");
    ledger.begin(0x100);
    ledger.add(0x100, make_flow(0x110, {0x120}));
    check_text(list(ledger.find({0x100, 0x999})), "memory 3000 in 100, flow 110 in 100",
               "the next look begins with the whole code again");

    // Changes of the database.
    ledger.forget({0x2ffe, 0x2fff});
    ledger.forget({0x3004, 0x3004});
    check_text(list(ledger.find({0x100})), "memory 3000 in 100, flow 110 in 100",
               "bytes beside a claim");
    ledger.forget({0x3003, 0x3003});
    check_text(list(ledger.find({0x100})), "flow 110 in 100", "the last byte of a claim");
    Claim jump = make_flow(0x140, {0x150});
    jump.code = DatabaseCode{{0x75, 0x0e}, {true, true}, {false, false}};
    ledger.add(0x100, jump);
    ledger.forget({0x142, 0x142});
    check_text(list(ledger.find({0x100})), "flow 110 in 100, flow 140 in 100",
               "the next instruction");
    ledger.forget({0x141, 0x141});
    check_text(list(ledger.find({0x100})), "flow 110 in 100", "the end of an instruction");
    ledger.drop(0x100);
    check_text(list(ledger.find({})), "equal 118 in 200", "one function is out of date");
    check(!ledger.has(0x100) && ledger.has(0x200), "only the other one was looked at");
    ledger.drop(0x500);
    check(!ledger.has(0x500), "nobody looks at a function by forgetting it");

    ledger.clear();
    check(ledger.find({}).claims.empty() && !ledger.has(0x200), "nothing is left");

    // Not more than three claims of a function, and five of all of them.
    ClaimLedger small(3, 5);
    for (const uint64_t function : {1, 2})
        for (uint64_t at = 0; at < 4 - function; ++at)
            small.add(function, make_flow(at, {0}));
    check_text(list(small.find({})),
               "flow 0 in 1, flow 1 in 1, flow 2 in 1, flow 0 in 2, flow 1 in 2",
               "as many claims as there can be");
    small.add(1, make_flow(2, {0}));
    check(small.find({}).is_complete, "a claim that is there does not need more room");
    small.add(1, make_flow(3, {0}));
    check(!small.find({1}).is_complete && small.find({2}).is_complete,
          "too many claims about one function");
    small.add(3, make_flow(0, {0}));
    check_text(list(small.find({3})), " and more", "too many claims about all of them");
    small.begin(1);
    small.add(1, make_flow(3, {0}));
    check(small.find({1}).is_complete, "the next look has room again");
    small.forget({0, 0});
    small.add(1, make_flow(0, {0}));
    small.add(1, make_flow(1, {0}));
    small.add(2, make_flow(2, {0}));
    check_text(list(small.find({})),
               "flow 3 in 1, flow 0 in 1, flow 1 in 1, flow 1 in 2, flow 2 in 2 and more",
               "what is forgotten needs no room");
}

// ---- Somebody who works with the program ----

class Program : public DatabaseReader
{
  public:
    DatabaseImage image;
    std::map<uint64_t, std::vector<uint8_t>> bytes;
    ClaimLedger ledger;
    // Those that the last question named, and whether it wanted to decompile them.
    std::vector<uint64_t> asked;
    bool has_decompiled = false;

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
        bytes[0x112e0] = {0x75, 0xee};
        // The recorded program has other code there.
        bytes[0x111e0] = {0x90};
    }
    DatabaseCode read(uint64_t address, size_t size) override
    {
        DatabaseCode code{std::vector<uint8_t>(size), std::vector<bool>(size),
                          std::vector<bool>(size)};
        if (const auto found = bytes.find(address); found != bytes.end())
            for (size_t at = 0; at < found->second.size() && at < size; ++at)
            {
                code.bytes[at] = found->second[at];
                code.is_known[at] = true;
            }
        return code;
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
    std::string name(uint64_t address) override
    {
        return address == 0x111d0 ? "add" : address == 0x112d0 ? "again" : "";
    }
    ClaimCollection claims(const std::vector<uint64_t> &functions, bool decompiles) override
    {
        asked = functions;
        has_decompiled = decompiles;
        return ledger.find(functions);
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
                                     const std::function<void()> other = std::move(meanwhile);
                                     meanwhile = nullptr;
                                     if (other)
                                         other();
                                     work(&progress);
                                 }));
    }
    // Members of all rows, or the error.
    std::string rows(const std::string &options, const std::vector<std::string> &names,
                     uint64_t recording = 1)
    {
        const Value answer = ask("consistency", recording, options);
        const Value *const list = answer.find("rows");
        if (!list)
            return answer.find("error") ? answer.find("error")->find("code")->plain()
                                        : answer.json();
        std::string text;
        for (const Value &row : *list->items())
        {
            text += text.empty() ? "" : ", ";
            for (const std::string &name : names)
                text += (&name == &names.front() ? "" : " ") + show(row.find(name));
        }
        const Value *const next = answer.find("next");
        return text + (next && !next->is_missing() ? "; " + next->plain() : "");
    }
    std::string facts(const std::string &options, const std::vector<std::string> &names,
                      uint64_t recording = 1)
    {
        const Value answer = ask("consistency", recording, options);
        std::string text;
        for (const std::string &name : names)
            text += (text.empty() ? "" : " ") + show(answer.find(name));
        return text;
    }
    static std::string show(const Value *value) { return value ? value->plain() : "nothing"; }

    Program program;
    // Done once, while the next question is answered.
    std::function<void()> meanwhile;

  private:
    Session session_;
};

void test_database(Desk &desk)
{
    ClaimLedger &ledger = desk.program.ledger;
    const uint64_t report = 0x112b0, process = 0x11200;
    // The loop of report() ends, and process() calls two functions there.
    ledger.add(report, make_flow(0x112e0, {0x112d0}));
    ledger.add(process, make_flow(0x1124c, {0x111d0}));
    ledger.add(process, make_flow(0x1124c, {0x111d0, 0x111d8}, "another test"));
    // "text" in front of the texts that report() makes.
    ledger.add(report, make_memory(0x101b4, {'t', 'e', 'x', 't'}));
    Claim quick = make_claim(Claim::Kind::value, 0x111e0, {0xffffffff});
    quick.place = "eax:after";
    quick.basis = Claim::Basis::proof;
    quick.code = desk.program.read(0x111e0, 1);
    ledger.add(0x111e0, quick);

    const std::vector<std::string> names = {"claim", "database_address", "result", "standing"};
    check_text(desk.rows("", names),
               "0 0x111e0 incomparable proven, 1 0x1124c disagreed contradicted, "
               "2 0x1124c corroborated observed, 3 0x112e0 disagreed contradicted, "
               "4 0x101b4 corroborated observed",
               "everything that the database knows");
    check(desk.program.asked.empty() && !desk.program.has_decompiled, "about all functions");
    check_text(desk.facts("", {"recordings", "claims_complete", "corroborated", "disagreed",
                               "incomplete", "incomparable", "count"}),
               "1 yes 2 2 0 1 5", "how many claims have each result");
    check_text(desk.rows(R"({"function":"0x112b0","decompile":true})", names),
               "0 0x112e0 disagreed contradicted, 1 0x101b4 corroborated observed", "one function");
    check(desk.program.asked == std::vector<uint64_t>{report} && desk.program.has_decompiled,
          "the database is asked about it");
    check_text(desk.rows(R"({"function":["0x112b0","0x111e0"]})", {"database_address"}),
               "0x112e0, 0x101b4, 0x111e0", "two functions in the order of the question");

    // What each of them needs to be understood.
    const std::vector<std::string> evidence = {
        "says",   "source",  "function", "recording",        "event", "context", "lane",
        "window", "address", "observed", "database_observed"};
    check_text(desk.rows(R"({"address":"0x112e0"})", evidence),
               "always goes on at again test 0x112b0 1 274 1530882 0 0 0x2012e0 0x2012e2 0x112e2",
               "the observation that refutes a claim");
    check_text(desk.rows(R"({"address":"0x1124c"})", evidence),
               "always goes on at add test 0x11200 1 96 1530882 0 0 0x20124c 0x2011d8 0x111d8, "
               "always goes on at add or 0x111d8 another test 0x11200 1 96 1530882 0 0 "
               "0x20124c 0x2011d8 0x111d8",
               "two claims about an instruction");

    // Parts of the list.
    check_text(desk.rows(R"({"result":"disagreed"})", {"claim"}), "1, 3", "one result");
    check_text(desk.rows(R"({"result":["disagreed","incomparable"],"limit":2})", {"claim"}),
               "0, 1; 2", "the first ones with two results");
    check_text(
        desk.rows(R"({"result":["disagreed","incomparable"],"from":2,"limit":2})", {"claim"}), "3",
        "the rest of them");
    check_text(desk.rows(R"({"kind":["memory","value"]})", {"claim", "kind"}), "0 value, 4 memory",
               "two kinds");
    check_text(desk.rows(R"({"address":["0x101b4","0x11200:0x112ff"]})", {"claim"}), "1, 2, 3, 4",
               "an address and a range");
    check_text(desk.facts(R"({"kind":"flow","limit":0})", {"count", "disagreed", "rows"}), "3 2 ",
               "only how many there are");
}

void test_recordings(Desk &desk)
{
    // The second recording has more letters.
    const std::vector<std::string> names = {"result",
                                            "standing",
                                            "recording",
                                            "recordings_applicable",
                                            "recordings_missing",
                                            "recordings_agreeing",
                                            "recordings_disagreeing"};
    const std::string wanted = "disagreed contradicted 1 2 0 0 2, corroborated consensus 1 2 0 2 0";
    check_text(desk.rows(R"({"address":"0x1124c","with":2})", names), wanted, "two recordings");
    check_text(desk.facts(R"({"with":2})", {"recordings", "disagreed"}), "1; 2 2", "their numbers");
    desk.ask("describe", 2, R"({"name":"longer","tags":["all"]})");
    check_text(desk.rows(R"({"address":"0x1124c","with":"all"})", names), wanted, "a group");
    // The second execution of the instruction calls add().
    check_text(desk.rows(R"({"address":"0x1124c","events":"100:120"})", names),
               "corroborated observed 1 1 0 1 0, corroborated observed 1 1 0 1 0",
               "a part of the recording");
    desk.ask("select", 1, R"({"events":"0:100"})");
    check_text(desk.rows(R"({"address":"0x112e0"})", {"result", "reason"}),
               "incomplete the instruction did not run", "the scope of the recording");
    check_text(desk.rows(R"({"address":"0x112e0","everything":true})", {"result"}), "disagreed",
               "without its scope");
    desk.ask("select", 1, R"({"everything":true})");
    // Somebody does something else meanwhile.
    desk.meanwhile = [&]
    {
        desk.ask("detach", 2);
        desk.program.ledger.clear();
    };
    check_text(desk.rows(R"({"address":"0x1124c","with":2})", names), wanted,
               "a recording that is detached meanwhile");
    check_text(desk.rows("", {}), "", "nothing was claimed since then");
}

void test_own_claims(Desk &desk)
{
    // The database has the code of the first two. The other one is about a text.
    const std::string claims = R"("claims":[
        {"kind":"flow","address":"0x112e0","values":"0x112d0"},
        {"kind":"value","address":"0x111e0","of":"eax:after","values":"0xffffffff"},
        {"kind":"text","text":"first text"}])";
    check_text(desk.rows("{" + claims + "}", {"kind", "result", "basis"}),
               "flow disagreed analysis, value incomparable analysis, text corroborated analysis",
               "claims of a script");
    // report() makes a text there. The code at 0x11392 does not run.
    check_text(desk.rows(R"({"claims":[
        {"kind":"text","address":"0x123b0","text":"text xyz 0\n","function":"0x112b0"},
        {"kind":"text","address":"0x123b0","text":"text abc 0\n","function":"0x112b0"},
        {"kind":"text","address":"0x123b0","text":"text xyz 0\n","function":"0x11392"},
        {"kind":"text","address":"0x123b0","text":"text abc 0\n","function":"0x11392"}]})",
                         {"result", "disagreeing", "reason"}),
               "disagreed 3 -, corroborated 0 -, "
               "incomplete 0 the function with this text did not run, corroborated 0 -",
               "texts of functions that ran, and of others");

    const Value exported = desk.ask("consistency", 1, R"({"export":true,)" + claims + "}");
    const ClaimFile file = read_claim_file(exported.json());
    check(file.claims.size() == 3 && file.program.base == 0x10000 &&
              file.program.digest == desk.program.image.digest,
          "claims with their program: " + exported.json());
    check(file.claims[0].code && file.claims[0].code->bytes[1] == 0xee &&
              file.claims[0].code->is_known[1] && !file.claims[0].code->is_known[2] &&
              !file.claims[2].code,
          "the exported claims have the code of the database");
    check_text(desk.show(exported.find("claims_complete")), "yes", "whether these are all");
    // No recording is needed to export something.
    desk.program.ledger.add(0x112b0, make_flow(0x112e0, {0x112d0}));
    const Value others = desk.ask("consistency", 9, R"({"export":true,"kind":"flow"})");
    check(read_claim_file(others.json()).claims.size() == 1, "claims of the database");
}

void test_mistakes(Desk &desk)
{
    for (const char *const options :
         {R"({"unknown":1})", R"({"kind":"nonsense"})", R"({"result":"nonsense"})",
          R"({"decompile":true})", R"({"claims":[],"function":"0x112b0"})",
          R"({"claims":[{"kind":"flow"}]})", R"({"claims":[{"kind":"nonsense"}]})",
          R"({"claims":7})", R"({"export":true,"limit":3})", R"({"address":"nowhere"})"})
        check_text(desk.rows(options, {}), "invalid", options);
    check_text(desk.rows("", {}, 9), "no-recording", "another recording");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 3)
    {
        std::fprintf(stderr, "usage: %s FIXTURES DIRECTORY\n", argv[0]);
        return 2;
    }
    test_ledger();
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
        test_database(desk);
        test_recordings(desk);
        test_own_claims(desk);
        test_mistakes(desk);
    }
    fs::remove_all(root);
    if (!failures)
        std::printf("trace claim report tests passed\n");
    return failures != 0;
}
