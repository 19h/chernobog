// What a run is expected to do, and what another run does instead. The recordings are pair-a.rxt
// and pair-b.rxt of the fixtures, and pair.c is their program. Baselines that are made up are
// compared with a simple calculation.
//
//     chernobog_trace_baseline_tests FIXTURES [FIRST COUNT]
#include "trace/baseline.hpp"
#include "trace/options.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>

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

std::string show(const StateReport &report, const std::vector<std::string> &names)
{
    std::string text;
    for (const Value &row : report.table.rows)
    {
        std::string line;
        for (const std::string &name : names)
        {
            const Value *const value = row.find(name);
            line += (line.empty() ? "" : " ") + (value ? value->plain() : "?");
        }
        text += (text.empty() ? "" : ", ") + line;
    }
    return text;
}
std::string totals(const StateReport &report)
{
    std::string text;
    for (const char *const name : {"same", "missing", "new", "changed", "undecided", "count"})
        text += (text.empty() ? "" : " ") + report.facts.find(name)->plain();
    return text;
}

// ---- Recordings ----

Baseline without_events(Baseline baseline)
{
    for (Baseline::Image &image : baseline.images)
    {
        for (Baseline::Code &code : image.code)
            code.event.reset();
        for (Baseline::Call &call : image.calls)
            call.event.reset();
    }
    return baseline;
}

void test_recordings(const fs::path &fixtures)
{
    const auto load = [&](const char *name)
    {
        const OpenTrace trace = open_trace(fixtures / name);
        return find_baseline(*trace.store, {}, std::nullopt);
    };
    const Baseline first = load("pair-a.rxt"), second = load("pair-b.rxt");
    check(first.images.size() == 1 && first.has_all_images && first.is_complete && first.has_calls,
          "a program without libraries");
    const Baseline::Image &image = first.images.at(0);
    check(image.file.path == "pair" && image.file.is_program, "the program");
    check(first.ends == std::vector<std::string>{"exited 1", "guest-exit"}, "how it ended");
    uint64_t executions = 0;
    for (const Baseline::Code &code : image.code)
        executions += code.executions;
    check(executions == 619, "every instruction that ran");
    check(image.calls.size() == 7 && image.calls[1].site == 0x124c &&
              image.calls[1].target == 0x11d0 && image.calls[1].count == 5 &&
              image.calls[1].event == uint64_t(110),
          "the calls");

    // A file has everything apart from the events.
    const std::string text = write_baseline(first);
    const Baseline again = read_baseline(text);
    check(write_baseline(again) == text, "a baseline in a file");
    check(text.find("\n{\"offset\":\"0x11c0\",\"sizes\":[") != std::string::npos,
          "a line for each run of code");

    const std::vector<std::string> names = {"what", "result", "offset", "end", "expected", "found"};
    BaselineOrder order;
    const StateReport same = check_baseline(again, first, order);
    const std::string all = std::to_string(image.code.size() + image.calls.size() + 2);
    check_text(totals(same), all + " 0 0 0 0 0", "the same run");
    check(!is_different(same), "nothing is different");

    // Only the first run came to these two instructions, and nothing else is new.
    const StateReport other = check_baseline(again, second, order);
    check_text(show(other, names),
               "end changed - - exited 1; guest-exit exited 4; guest-exit, "
               "code missing 0x1296 0x1298 1 0, code missing 0x130e 0x1311 1 0",
               "other arguments");
    check(is_different(other), "something is missing");
    check_text(show(check_baseline(read_baseline(write_baseline(second)), first, order),
                    {"what", "result", "offset", "expected", "found", "event"}),
               "end changed - exited 4; guest-exit exited 1; guest-exit -, "
               "code new 0x1296 0 1 553, code new 0x130e 0 1 " +
                   std::to_string(*std::find_if(image.code.begin(), image.code.end(),
                                                [](const Baseline::Code &code)
                                                { return code.offset == 0x130e; })
                                       ->event),
               "the other way around");
    order.compares_counts = true;
    check(!is_different(check_baseline(again, first, order)), "the same counts");
    const StateReport counts = check_baseline(again, second, order);
    const std::string calls =
        show(counts, {"what", "offset", "target_offset", "expected", "found"});
    check(calls.find("call 0x124c 0x11d0 5 4, call 0x124c 0x11d8 8 4") != std::string::npos,
          "how often something was called: " + calls);

    // Nothing is certain when a part of the execution is not there.
    order.compares_counts = false;
    Baseline cut = second;
    cut.is_complete = false;
    const StateReport undecided = check_baseline(again, cut, order);
    check_text(show(undecided, {"what", "result", "offset"}),
               "end undecided -, code undecided 0x1296, code undecided 0x130e",
               "a recording with a gap");
    check(!is_different(undecided), "nothing is certainly different");
    cut = without_events(first);
    cut.is_complete = false;
    check(is_different(check_baseline(cut, second, order)), "a baseline with a gap");

    // No image is wanted.
    const OpenTrace trace = open_trace(fixtures / "pair-a.rxt");
    const Baseline nothing = find_baseline(*trace.store, {}, std::vector<uint32_t>());
    check(nothing.images.empty() && !nothing.has_all_images, "no images");
    check_text(totals(check_baseline(nothing, first, order)), "1 0 0 0 0 0",
               "other images are not compared");

    // The call of `inspect` with "abc", which is not where the other run made it.
    Filter scope;
    scope.end = 65;
    const Baseline part = find_baseline(*trace.store, scope, std::nullopt);
    check(part.ends.empty() && part.is_complete, "a part of a recording");
    executions = 0;
    for (const Baseline::Code &code : part.images.at(0).code)
        executions += code.executions;
    check(executions == 65, "only the instructions of the part");
    check(is_different(check_baseline(part, first, order)), "a part does not have everything");
}

// How a run ended.
void test_ends()
{
    const auto compare = [](std::vector<std::string> expected, std::vector<std::string> found,
                            bool was_complete, bool is_complete)
    {
        Baseline one, other;
        one.ends = std::move(expected);
        one.is_complete = was_complete;
        other.ends = std::move(found);
        other.is_complete = is_complete;
        const StateReport report = check_baseline(one, other, {});
        return show(report, {"what", "result", "expected", "found"}) + " | " + totals(report);
    };
    check_text(compare({"exited 0"}, {"exited 0"}, true, true), " | 1 0 0 0 0 0", "the same end");
    check_text(compare({"exited 0"}, {"killed 11"}, true, true),
               "end changed exited 0 killed 11 | 0 0 0 1 0 1", "another end");
    check_text(compare({"guest-exit"}, {"size-limit"}, true, false),
               "end undecided guest-exit size-limit | 0 0 0 0 1 1", "a recording that ended first");
    check_text(compare({"exited 0"}, {}, true, true), " | 0 0 0 0 0 0", "a part has no end");
}

// ---- Images ----

rxt::Module make_file(const std::string &name, uint8_t identity, uint8_t digest)
{
    rxt::Module file;
    file.format = rxt::ImageFormat::elf;
    file.path = name;
    if (identity)
        file.identity = {identity};
    if (digest)
        file.digest.emplace().fill(digest);
    file.size = 0x1000;
    return file;
}

void test_images()
{
    const auto make = [](std::vector<rxt::Module> files)
    {
        Baseline baseline;
        baseline.is_complete = true;
        baseline.ends = {"guest-exit"};
        for (rxt::Module &file : files)
        {
            baseline.images.emplace_back().file = std::move(file);
            baseline.images.back().code.push_back({0x10, 4, 1, uint64_t(7)});
        }
        return baseline;
    };
    const auto compare =
        [&](std::vector<rxt::Module> expected, std::vector<rxt::Module> found, bool by_name = false)
    {
        BaselineOrder order;
        order.by_name = by_name;
        const StateReport report =
            check_baseline(make(std::move(expected)), make(std::move(found)), order);
        return show(report, {"what", "result", "name", "expected", "found"}) + " | " +
               totals(report);
    };
    check_text(compare({make_file("a", 1, 0)}, {make_file("renamed", 1, 0)}), " | 3 0 0 0 0 0",
               "the same build with another name");
    // What an offset means in another build is not known.
    check_text(compare({make_file("a", 1, 0)}, {make_file("a", 2, 0)}),
               "image changed a 01 02 | 1 0 0 1 0 1", "another build");
    check_text(compare({make_file("a", 1, 0)}, {make_file("a", 2, 0)}, true), " | 3 0 0 0 0 0",
               "another build with the same offsets");
    check_text(compare({make_file("a", 1, 0)}, {make_file("b", 2, 0)}, true),
               "image missing a 01 -, image new b - 02 | 1 1 1 0 0 2", "other names");
    check_text(compare({make_file("a", 0, 0)}, {make_file("a", 0, 0)}), " | 3 0 0 0 0 0",
               "files without an identity");
    std::string digest;
    for (int byte = 0; byte < 32; ++byte)
        digest += "03";
    check_text(compare({make_file("a", 0, 0)}, {make_file("b", 0, 3)}),
               "image missing a - -, image new b - " + digest + " | 1 1 1 0 0 2",
               "a file without a version");
    check_text(compare({make_file("a", 1, 0)}, {make_file("b", 2, 0)}),
               "image missing a 01 -, image new b - 02 | 1 1 1 0 0 2", "other files");
    // The second one is certainly the same file, whatever the first one is called.
    check_text(compare({make_file("a", 1, 0), make_file("b", 2, 0)},
                       {make_file("a", 2, 0), make_file("c", 3, 0)}),
               "image missing a 01 -, image new c - 03 | 3 1 1 0 0 2", "a file with another name");
}

// The images of a call have other numbers in another recording.
void test_calls_between_images()
{
    Baseline expected, found;
    expected.is_complete = found.is_complete = true;
    expected.has_calls = found.has_calls = true;
    for (rxt::Module file : {make_file("a", 1, 0), make_file("b", 2, 0), make_file("c", 3, 0)})
        expected.images.emplace_back().file = std::move(file);
    expected.images[0].calls = {{0x10, 1, 0x20, 1, {}}, {0x10, 2, 0x30, 1, {}}};
    for (rxt::Module file : {make_file("b", 2, 0), make_file("c", 4, 0), make_file("a", 1, 0)})
        found.images.emplace_back().file = std::move(file);
    const std::vector<std::string> names = {"what",     "result",      "name",
                                            "offset",   "target_name", "target_offset",
                                            "expected", "found",       "event"};
    // The other version of "c" can have the function somewhere else.
    found.images[2].calls = {{0x10, 0, 0x20, 1, uint64_t(9)}, {0x10, 1, 0x34, 1, uint64_t(5)}};
    check_text(show(check_baseline(expected, found, {}), names), "image changed c - - - 03 04 -",
               "a call of another version");
    found.images[2].calls = {{0x10, 0, 0x28, 1, uint64_t(5)}};
    check_text(show(check_baseline(expected, found, {}), names),
               "image changed c - - - 03 04 -, call missing a 0x10 b 0x20 1 0 -, "
               "call new a 0x10 b 0x28 0 1 5",
               "a call of another function");
}

void test_mistakes()
{
    const auto problem = [](const std::string &json)
    {
        try
        {
            read_baseline(json);
            return std::string("no problem");
        }
        catch (const std::invalid_argument &error)
        {
            return std::string(error.what());
        }
    };
    check_text(problem("{}"), "this is no baseline, which has a \"baseline_schema\"", "nothing");
    check_text(problem(R"({"baseline_schema":2})"),
               "the baseline needs another version of this program", "a later version");
    const std::string start =
        R"({"baseline_schema":1,"images":[{"file":)"
        R"({"name":"a","base":"0x0","size":"0x10","architectures":["x86-64"]})";
    check_text(problem(start + "}]}"), "no problem", "an image in which nothing ran");
    check_text(problem(R"({"baseline_schema":1,"images":[{}]})"), "image 0: \"file\" is missing",
               "an image without a file");
    check_text(problem(start + R"(,"code":[{"offset":"0x4","sizes":[1],"executions":1},)"
                               R"({"offset":"0x4","sizes":[1],"executions":1}]}]})"),
               "image 0: the code is not in the order of its offsets", "code that is there twice");
    check_text(
        problem(start + R"(,"code":[{"offset":"0x4","executions":1,"size":[1]}]}]})").substr(0, 9),
        "image 0: ", "an unknown member");
    check_text(problem(start + R"(,"code":[{"offset":"0x4","executions":1,"sizes":[99]}]}]})"),
               "image 0: no instruction has 99 bytes", "a size");
    check_text(problem(start + R"(,"calls":[{"site":1,"image":1,"target":2,"count":1}]}]})"),
               "image 0: there is no image 1", "an image that is not there");
}

// ---- Baselines that are made up ----

using Counts = std::map<uint64_t, uint64_t>;

struct Model
{
    // The sizes are the same in all runs, because it is the same file.
    std::map<uint64_t, uint32_t> sizes;

    // Code does not run in the order of its offsets.
    static uint64_t event_of(uint64_t offset) { return offset * 7919 % 100003; }

    Baseline make(const Counts &code,
                  const std::map<std::pair<uint64_t, uint64_t>, uint64_t> &calls,
                  bool is_complete) const
    {
        Baseline baseline;
        baseline.ends = {"guest-exit"};
        baseline.is_complete = is_complete;
        baseline.has_calls = true;
        Baseline::Image &image = baseline.images.emplace_back();
        image.file = make_file("a", 1, 1);
        for (const auto &[offset, count] : code)
            image.code.push_back({offset, sizes.at(offset), count, event_of(offset)});
        for (const auto &[place, count] : calls)
            image.calls.push_back({place.first, 0, place.second, count, place.first});
        return baseline;
    }
};

std::string decide(uint64_t expected, uint64_t found, bool wants_counts, bool was_complete,
                   bool is_complete)
{
    const auto is_same = [&](uint64_t one, uint64_t other)
    { return wants_counts ? one == other : !one == !other; };
    if (is_same(expected, found))
        return "same";
    // What is not complete can have had more. Nothing in the tests has more than 3.
    for (uint64_t one = expected; one <= (was_complete ? expected : 3); ++one)
        for (uint64_t other = found; other <= (is_complete ? found : 3); ++other)
            if (is_same(one, other))
                return "undecided";
    return !found ? "missing" : !expected ? "new" : "changed";
}

void test_random(uint64_t seed)
{
    std::mt19937_64 random(seed);
    const auto pick = [&](uint64_t most) { return random() % (most + 1); };
    Model model;
    for (uint64_t offset = 0x100; model.sizes.size() < 40; offset += model.sizes[offset])
    {
        // Something that never runs can be between two instructions.
        offset += pick(3) ? 0 : 1 + pick(5);
        model.sizes[offset] = uint32_t(1 + pick(6));
    }
    std::array<Counts, 2> code;
    std::array<std::map<std::pair<uint64_t, uint64_t>, uint64_t>, 2> calls;
    for (const auto &[offset, size] : model.sizes)
    {
        const uint64_t count = 1 + pick(1);
        for (size_t side = 0; side < 2; ++side)
        {
            if (pick(4))
                code[side][offset] = pick(5) ? count : 3;
            if (!pick(5))
                for (uint64_t target = 0; target <= pick(2); ++target)
                    calls[side][{offset, target}] = 1 + pick(1);
        }
    }
    const std::array<bool, 2> is_complete = {pick(3) != 0, pick(3) != 0};
    const Baseline expected =
        read_baseline(write_baseline(model.make(code[0], calls[0], is_complete[0])));
    const Baseline found = model.make(code[1], calls[1], is_complete[1]);
    BaselineOrder order;
    order.compares_counts = pick(1);
    order.limit = 1000;
    const StateReport report = check_baseline(expected, found, order);

    // One line for each instruction or call that is not the same.
    std::vector<std::string> wanted, shown;
    std::map<std::string, uint64_t> all;
    // The file and the end are the same.
    all["same"] = 2;
    const auto count_of = [](const auto &counts, const auto &key)
    {
        const auto entry = counts.find(key);
        return entry == counts.end() ? 0 : entry->second;
    };
    const auto add = [&](uint64_t before, uint64_t now, const std::string &place)
    {
        if (!before && !now)
            return;
        const std::string result =
            decide(before, now, order.compares_counts, is_complete[0], is_complete[1]);
        ++all[result];
        if (result != "same")
            wanted.push_back(place + " " + result + " " + std::to_string(before) + " " +
                             std::to_string(now));
    };
    for (const auto &[offset, size] : model.sizes)
        add(count_of(code[0], offset), count_of(code[1], offset), std::to_string(offset));
    for (const auto &[offset, size] : model.sizes)
        for (uint64_t target = 0; target <= 2; ++target)
            add(count_of(calls[0], std::pair(offset, target)),
                count_of(calls[1], std::pair(offset, target)),
                std::to_string(offset) + ">" + std::to_string(target));
    for (const Value &row : report.table.rows)
    {
        const auto number = [&](const char *name)
        { return *parse_number(row.find(name)->plain()); };
        const std::string rest = " " + row.find("result")->plain() + " " +
                                 row.find("expected")->plain() + " " + row.find("found")->plain();
        if (row.find("what")->plain() == "call")
        {
            shown.push_back(std::to_string(number("offset")) + ">" +
                            std::to_string(number("target_offset")) + rest);
            continue;
        }
        uint64_t instructions = 0, end = number("offset");
        std::optional<uint64_t> event;
        for (auto entry = model.sizes.find(end);
             entry != model.sizes.end() && entry->first == end && end != number("end");
             ++entry, ++instructions)
        {
            shown.push_back(std::to_string(end) + rest);
            if (count_of(code[1], end))
                event = std::min(event.value_or(~uint64_t(0)), Model::event_of(end));
            end += entry->second;
        }
        check(end == number("end"), "a row has no gap");
        check(instructions == number("instructions"), "the instructions of a row");
        check(row.find("event")->plain() == (event ? std::to_string(*event) : "-"),
              "the first event of a row");
    }
    const std::string name = "seed " + std::to_string(seed);
    check(shown == wanted, name + ": the rows");
    std::string sums;
    for (const char *const result : {"same", "missing", "new", "changed", "undecided"})
        sums += std::to_string(all[result]) + " ";
    check_text(totals(report), sums + std::to_string(report.table.rows.size()), name);
    check(is_different(report) == (all["missing"] || all["new"] || all["changed"]),
          name + ": whether something is different");

    // The same rows in parts.
    std::string parts;
    order.limit = 1 + pick(4);
    for (;;)
    {
        const StateReport part = check_baseline(expected, found, order);
        check(part.table.rows.size() <= order.limit, name + ": the limit");
        const std::string text = show(part, report.table.columns);
        parts += (parts.empty() || text.empty() ? "" : ", ") + text;
        if (part.table.next.is_missing())
            break;
        order.from = *part.table.next.get_number();
    }
    check(parts == show(report, report.table.columns), name + ": the rows in parts");
}
} // namespace

int main(int count, char **arguments)
{
    if (count != 2 && count != 4)
    {
        std::fprintf(stderr, "usage: %s FIXTURES [FIRST COUNT]\n", arguments[0]);
        return 2;
    }
    try
    {
        const uint64_t first = count == 4 ? std::strtoull(arguments[2], nullptr, 0) : 1,
                       seeds = count == 4 ? std::strtoull(arguments[3], nullptr, 0) : 500;
        test_recordings(fs::u8path(arguments[1]));
        test_ends();
        test_images();
        test_calls_between_images();
        test_mistakes();
        for (uint64_t seed = first; seed < first + seeds; ++seed)
            test_random(seed);
    }
    catch (const std::exception &error)
    {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        ++failures;
    }
    std::printf("%d failures\n", failures);
    return failures != 0;
}
