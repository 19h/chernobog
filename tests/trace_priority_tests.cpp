// Which places of a function come first because of recordings, and what scripts learn about it.
// The recordings are pair-a.rxt and pair-b.rxt of the fixtures, and pair.c is their program.
#include "trace/json.hpp"
#include "trace/priorities.hpp"
#include "trace/requests.hpp"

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
std::string hexadecimal_text(uint64_t value)
{
    char text[32];
    std::snprintf(text, sizeof(text), "%llx", static_cast<unsigned long long>(value));
    return text;
}

// ---- Somebody who works with the program ----

class ChosenPriorities : public Priorities
{
  public:
    PrioritySettings settings() const override { return settings_; }
    void choose(const PrioritySettings &settings) override
    {
        settings_ = settings;
        ++changes;
    }
    int changes = 0;

  private:
    PrioritySettings settings_;
};

class Program : public DatabaseReader
{
  public:
    DatabaseImage image;
    std::map<uint64_t, std::vector<uint8_t>> bytes;
    ChosenPriorities order;
    bool has_order = true;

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
        bytes[0x11283] = {0x90};
    }
    DatabaseCode read(uint64_t address, size_t size) override
    {
        DatabaseCode code{std::vector<uint8_t>(size), std::vector<bool>(size),
                          std::vector<bool>(size)};
        for (const auto &[start, contents] : bytes)
            for (size_t at = 0; at < contents.size(); ++at)
                if (start + at >= address && start + at - address < size)
                {
                    code.bytes[start + at - address] = contents[at];
                    code.is_known[start + at - address] = true;
                }
        return code;
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
    std::string name(uint64_t address) override { return address == 0x112b0 ? "report" : ""; }
    Priorities *priorities() override { return has_order ? &order : nullptr; }
};

class Desk
{
  public:
    explicit Desk(const fs::path &root)
        : session("/pair.i64", program.image,
                  Session::Places{root / "cache", root / "data" / "traces.sqlite"})
    {
    }
    Value ask(const std::string &name, uint64_t recording = 0, const std::string &options = "",
              const std::string &path = "")
    {
        Progress progress;
        return parse_json(answer(session, program, {name, recording, path, options},
                                 [&](const std::function<void(Progress *)> &work)
                                 { work(&progress); }));
    }
    static std::string show(const Value *value) { return value ? value->plain() : "nothing"; }
    std::string facts(const std::string &options, const std::vector<std::string> &names)
    {
        const Value answer = ask("priority", 0, options);
        if (const Value *const error = answer.find("error"))
            return error->find("code")->plain();
        std::string text;
        for (const std::string &name : names)
            text += (text.empty() ? "" : " ") + show(answer.find(name));
        return text;
    }
    std::string rows(const std::string &options, const std::vector<std::string> &names)
    {
        const Value answer = ask("priority", 0, options);
        const Value *const list = answer.find("rows");
        if (!list)
            return answer.json();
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
    std::vector<NumberedRecording> recordings(const std::vector<uint32_t> &numbers)
    {
        std::vector<NumberedRecording> result;
        for (const uint32_t number : numbers)
            result.push_back({number, session.find(number)->loaded});
        return result;
    }

    Program program;
    Session session;
};

// The reason, and where it comes from.
std::string show(const PriorityCause &cause)
{
    std::string text = name_of(cause.reason);
    if (cause.reason != PriorityReason::usual)
        text += " " + std::to_string(cause.recording) + ":" + std::to_string(cause.event) + " " +
                hexadecimal_text(cause.address);
    return text + (cause.claim.empty() ? "" : " (" + cause.claim + ")");
}

// ---- The order ----

void test_order(Program &program)
{
    CodeComparer comparer(program);
    check(SiteOrder().is_usual(), "an order without recordings");
    check_text(show(SiteOrder().find(0x100, {0x100, 0x1ff})), "usual", "without recordings");

    PriorityEvidence evidence;
    evidence.disputes = {{PriorityReason::disputed, 2, 70, 0x120, "first"},
                         {PriorityReason::disputed, 1, 5, 0x120, "second"},
                         {PriorityReason::disputed, 3, 9, 0x13f, "third"}};
    const SiteOrder order(evidence, comparer);
    check(!order.is_usual(), "an order with recordings");
    const AddressRange block{0x118, 0x13f};
    check_text(show(order.find(0x120, block)), "disputed 2:70 120 (first)",
               "the first recording that refutes something");
    check_text(show(order.find(0x118, block)), "near-dispute 2:70 120 (first)",
               "something else in the block");
    check_text(show(order.find(0x130, {0x121, 0x13f})), "near-dispute 3:9 13f (third)",
               "the last byte of a block");
    check_text(show(order.find(0x130, {0x121, 0x13e})), "usual", "another block");
    // An instruction can have come from elsewhere.
    check_text(show(order.find(0x13f, {0x500, 0x510})), "disputed 3:9 13f (third)",
               "an instruction outside of its block");
}

void test_schedule(Program &program)
{
    CodeComparer comparer(program);
    PriorityEvidence evidence;
    evidence.disputes = {{PriorityReason::disputed, 1, 70, 0x120, "claim"}};
    Schedule schedule({PriorityMode::disagreements, true}, SiteOrder(evidence, comparer), {"why"});
    const AddressRange block{0x118, 0x13f}, other{0x200, 0x2ff};
    check(schedule.rank(0x120, block) < schedule.rank(0x121, block) &&
              schedule.rank(0x121, block) < schedule.rank(0x200, other) &&
              schedule.rank(0x200, other) == schedule.rank(0x201, other),
          "disputed places come first, then those beside them");

    schedule.add(0x120, block, CheckResult::unresolved, 10);
    schedule.add(0x200, other, CheckResult::unchanged, 20);
    schedule.add(0x120, block, CheckResult::proved, 30);
    schedule.add(0x200, other, CheckResult::unresolved, 40);
    check(schedule.checks().size() == 2 && schedule.is_complete(), "two places");
    const SiteCheck &first = schedule.checks()[0], &second = schedule.checks()[1];
    check(first.address == 0x120 && first.times == 2 && first.elapsed_ns == 40 &&
              first.result == CheckResult::proved,
          "a place is proven in the second try");
    check(second.address == 0x200 && second.times == 2 && second.elapsed_ns == 60 &&
              second.result == CheckResult::unchanged,
          "a place was done before the time was over");

    for (uint64_t at = 0; at < Schedule::most_checks; ++at)
        schedule.add(0x1000 + at, other, CheckResult::unchanged, 1);
    check(schedule.checks().size() == Schedule::most_checks && !schedule.is_complete(),
          "too many places");
    schedule.add(0x120, block, CheckResult::proved, 1);
    check(schedule.checks()[0].times == 3, "a known place is still counted");
}

// The addresses of an order that have a reason.
std::string list(const SiteOrder &order, uint64_t first, uint64_t last)
{
    std::string text;
    for (uint64_t address = first; address <= last; ++address)
        if (const PriorityCause cause = order.find(address, {address, address});
            cause.reason != PriorityReason::usual)
            text += (text.empty() ? "" : ", ") + show(cause);
    return text;
}

void test_recordings(Desk &desk)
{
    const auto find = [&](PriorityMode mode, const std::vector<uint32_t> &recordings,
                          const std::vector<AddressRange> &ranges,
                          const std::vector<Claim> &claims = {})
    {
        std::vector<std::string> texts;
        for (const Claim &claim : claims)
            texts.push_back(describe(claim));
        CodeComparer comparer(desk.program);
        return SiteOrder(find_evidence(mode, desk.recordings(recordings), ranges, claims, texts),
                         comparer);
    };

    // The condition of inspect() at 0x11283 has other code in the database. Only the first
    // program had an empty argument and came to 0x11296.
    const AddressRange inspect{0x11270, 0x112a7}, never{0x11392, 0x113ff};
    check_text(list(find(PriorityMode::observed, {1}, {inspect, never}), 0x11000, 0x113ff),
               "observed 1:16 11270, observed 1:17 11271, observed 1:18 11274, "
               "observed 1:66 11279, observed 1:67 1127b, observed 1:68 11280, "
               "observed 1:70 11285, observed 1:71 11287, observed 1:72 11289, "
               "observed 1:73 1128c, observed 1:233 11291, observed 1:234 11294, "
               "observed 1:553 11296, observed 1:235 11298, observed 1:236 1129a, "
               "observed 1:237 112a1, observed 1:238 112a4, observed 1:239 112a5",
               "what the first program has executed");
    check_text(list(find(PriorityMode::observed, {2, 1}, {never, inspect}), 0x11000, 0x113ff),
               "observed 2:16 11270, observed 2:17 11271, observed 2:18 11274, "
               "observed 2:74 11279, observed 2:75 1127b, observed 2:76 11280, "
               "observed 2:241 11285, observed 2:242 11287, observed 2:243 11289, "
               "observed 2:244 1128c, observed 2:307 11291, observed 2:308 11294, "
               "observed 1:553 11296, observed 2:78 11298, observed 2:79 1129a, "
               "observed 2:80 112a1, observed 2:81 112a4, observed 2:82 112a5",
               "what one of both has executed");
    check(find(PriorityMode::observed, {}, {inspect}).is_usual(), "no recording");
    check(find(PriorityMode::observed, {1}, {never}).is_usual(), "code that did not run");
    check(find(PriorityMode::observed, {1}, {{0x90000, 0x90010}}).is_usual(),
          "code that the program does not have");

    // The loop of report() ends. Something reads a word of the results that is not zero.
    Claim loop;
    loop.address = 0x112e0;
    loop.values = {0x112d0};
    loop.has_addresses = true;
    Claim right = loop;
    right.address = 0x1124c;
    right.values = {0x111d0, 0x111d8};
    Claim results;
    results.kind = Claim::Kind::memory;
    results.address = 0x123a0;
    results.bytes = {0, 0, 0, 0};
    results.uses = {0x11298, 0x112a1};
    const SiteOrder disputes =
        find(PriorityMode::disagreements, {1}, {{0x112b0, 0x1133f}}, {loop, right, results});
    // The loop ends for the first time at 274, and 556 increments the word for the second time.
    check_text(list(disputes, 0x11000, 0x12fff),
               "disputed 1:556 11298 (memory at 0x123a0: reads always find the bytes 00000000), "
               "disputed 1:556 112a1 (memory at 0x123a0: reads always find the bytes 00000000), "
               "disputed 1:274 112e0 (always goes on at 0x112d0)",
               "places where claims are refuted");
    check(find(PriorityMode::disagreements, {1}, {inspect}, {right}).is_usual(),
          "a claim that nothing refutes");
    check(find(PriorityMode::disagreements, {1}, {inspect}).is_usual(), "no claims");

    check(is_quick(loop) && is_quick(results), "claims about an instruction and about memory");
    Claim text;
    text.kind = Claim::Kind::text;
    check(!is_quick(text), "a claim that needs the whole recording");
    Claim no_return;
    no_return.kind = Claim::Kind::no_return;
    check(!is_quick(no_return), "a claim that needs all calls");

    // Only what is refuted says something about the rest of a block.
    const SiteOrder executed = find(PriorityMode::observed, {1}, {inspect});
    check_text(show(executed.find(0x11283, inspect)), "usual", "beside code that has run");
}

// ---- Questions about it ----

void test_questions(Desk &desk)
{
    const std::vector<std::string> settings = {"mode", "deterministic"};
    check_text(desk.facts("", settings), "off no", "nothing was chosen");
    check_text(desk.facts("", {"functions", "checks", "complete", "recordings", "omitted", "rows"}),
               "0 0 yes   ", "nothing was analyzed");
    check(desk.program.order.changes == 0, "a question changes nothing");
    check_text(desk.facts(R"({"mode":"observed"})", settings), "observed no", "a mode");
    check_text(desk.facts(R"({"deterministic":true})", settings), "observed yes", "the mode stays");
    check_text(desk.facts(R"({"mode":"disagreements","deterministic":false})", settings),
               "disagreements no", "both");
    const int changes = desk.program.order.changes;
    for (const char *const options :
         {R"({"mode":"nonsense"})", R"({"mode":"off","unknown":1})", R"({"mode":7})",
          R"({"mode":"off","limit":1000000000})", R"({"mode":"off","function":"nowhere"})"})
        check_text(desk.facts(options, settings), "invalid", options);
    check(desk.program.order.changes == changes, "mistakes change nothing");
    check_text(desk.facts("", settings), "disagreements no", "the settings after mistakes");

    CodeComparer comparer(desk.program);
    PriorityEvidence evidence;
    evidence.disputes = {{PriorityReason::disputed, 2, 70, 0x112e0, "always goes on"}};
    const auto one =
        std::make_shared<Schedule>(desk.program.order.settings(), SiteOrder(evidence, comparer),
                                   std::vector<std::string>{"why", "what"});
    const AddressRange block{0x112d0, 0x112e1}, other{0x112e2, 0x112f0};
    one->add(0x112e0, block, CheckResult::unresolved, 3000);
    one->add(0x112d2, block, CheckResult::proved, 2000);
    one->add(0x112e8, other, CheckResult::unchanged, 1000);
    desk.program.order.begin(0x112b0, one);
    const auto two = std::make_shared<Schedule>(desk.program.order.settings(), SiteOrder(),
                                                std::vector<std::string>{"why"});
    two->add(0x11283, {0x11270, 0x11290}, CheckResult::unchanged, 1999);
    desk.program.order.begin(0x11270, two);

    check_text(desk.facts("", {"functions", "checks", "prioritized", "completed", "unresolved",
                               "elapsed_us", "omitted"}),
               "2 4 2 3 1 7 what; why", "all functions together");
    check_text(desk.facts(R"({"function":"0x112b0"})", {"functions", "checks", "omitted"}),
               "1 3 what; why", "one function");
    const Value answer = desk.ask("priority");
    const std::vector<Value> *const recordings = answer.find("recordings")->items();
    check(recordings->size() == 1 && (*recordings)[0].find("recording")->plain() == "2" &&
              (*recordings)[0].find("key")->plain() == desk.session.find(2)->key,
          "the recording that has a say");
    const std::vector<std::string> names = {"function", "name",      "order",  "database_address",
                                            "reason",   "recording", "event",  "cause_address",
                                            "says",     "times",     "result", "elapsed_us"};
    check_text(desk.rows("", names),
               "0x11270 - 0 0x11283 usual - - - - 1 unchanged 1, "
               "0x112b0 report 0 0x112e0 disputed 2 70 0x112e0 always goes on 1 unresolved 3, "
               "0x112b0 report 1 0x112d2 near-dispute 2 70 0x112e0 always goes on 1 proved 2, "
               "0x112b0 report 2 0x112e8 usual - - - - 1 unchanged 1",
               "every place with its reason");
    check_text(desk.rows(R"({"limit":0})", {"database_address"}), "; 0", "only the counts");
    check_text(desk.rows(R"({"limit":2})", {"database_address"}), "0x11283, 0x112e0; 2",
               "the first places");
    check_text(desk.rows(R"({"from":2,"limit":2})", {"database_address"}), "0x112d2, 0x112e8",
               "the other places");
    check_text(desk.rows(R"({"from":9})", {"database_address"}), "", "behind the last one");

    // Another look at the function, without recordings.
    desk.program.order.begin(0x112b0, nullptr);
    check_text(desk.rows("", {"database_address"}), "0x11283", "a function has the usual order");
    desk.program.order.forget();
    check_text(desk.rows("", {"database_address"}), "", "nothing is left");
    desk.program.has_order = false;
    check_text(desk.facts("", settings), "unavailable", "a program without such analyses");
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
        test_order(desk.program);
        test_schedule(desk.program);
        test_recordings(desk);
        test_questions(desk);
    }
    fs::remove_all(root);
    if (!failures)
        std::printf("trace priority tests passed\n");
    return failures != 0;
}
