// The views of functions that other threads make: the same ones as without threads, in the right
// order, and an end whenever somebody wants it.
//
//     chernobog_symbolic_job_tests tests/fixtures/symbolic [FILE.code...]
//
// also takes other functions.
#include "symbolic/code/text.hpp"
#include "symbolic/work/view_job.hpp"
#include "symbolic_random.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

using namespace symbolic_tests;
using std::chrono::milliseconds;

namespace
{
using Clock = std::chrono::steady_clock;
// Longer than all of this takes on a slow computer.
constexpr milliseconds long_time(60000);

struct Function
{
    std::shared_ptr<const Code> code;
    Signature signature;
};

Function read_function(const std::filesystem::path &path)
{
    std::ifstream file(path);
    std::ostringstream content;
    content << file.rdbuf();
    Function function;
    function.code = std::make_shared<const Code>(parse_code(content.str()));
    for (const Register &each : function.code->registers)
        if (each.name == "rax")
            function.signature.results.push_back(each.place);
    return function;
}

// Every address has a name, so that a text shows whether it got them.
Names name_all(const std::vector<uint64_t> &addresses)
{
    Names names;
    for (const uint64_t address : addresses)
        names.items.emplace(address, Names::Item{"at_" + std::to_string(address), 1, Type::none});
    return names;
}

struct Expected
{
    View::Detail detail = View::Detail::complete;
    std::string text;
    std::vector<uint64_t> addresses;
};

// What a job does, one step after the other.
using Make = View (*)(const Code &, const Signature &, const ViewOptions &);
Expected write(const Function &function, const ViewOptions &options, Make make = make_view)
{
    View view = make(*function.code, function.signature, options);
    Expected expected{view.detail, {}, list_addresses(view.outline)};
    Text text = write_text(*view.description.code, view.outline, function.signature,
                           name_all(expected.addresses));
    std::vector<Line> lines = write_detail(view.detail);
    for (Line &line :
         write_assumptions(list_assumptions(*view.description.model, view.outline, text)))
        lines.push_back(std::move(line));
    lines.insert(lines.end(), text.lines.begin(), text.lines.end());
    text.lines = std::move(lines);
    expected.text = to_text(text);
    return expected;
}

ViewJob::Order make_order(const Function &function, const ViewOptions &options,
                          milliseconds patience)
{
    ViewJob::Order order;
    order.code = function.code;
    order.signature = function.signature;
    order.options = options;
    order.patience = patience;
    return order;
}

// Waits until `is_there` is true. False after a long time.
template <typename Condition> bool wait_for(const ViewJob &job, const Condition &is_there)
{
    const Clock::time_point end = Clock::now() + long_time;
    while (!is_there())
    {
        if (Clock::now() > end)
            return false;
        job.wait(milliseconds(1));
        // `wait` returns at once when something else is there.
        std::this_thread::yield();
    }
    return true;
}

bool is_same(const ViewJob &job, const Expected &expected, const std::string &name)
{
    const ViewJob::Shown *shown = job.shown();
    return check(shown && shown->detail == expected.detail, name + ": it has another detail") &&
           check(to_text(shown->text) == expected.text, name + ": the text is another one:\n" +
                                                            expected.text + "\n" +
                                                            to_text(shown->text)) &&
           check(shown->text.variables.empty(), name + ": it has terms that are gone");
}

// Gives all names at once until nothing more comes.
bool finish(ViewJob &job)
{
    return wait_for(job,
                    [&]
                    {
                        if (const auto request = job.take_request())
                            job.give_names(request->number, name_all(request->addresses));
                        job.take_view();
                        return !job.is_working() && !job.take_view();
                    });
}

void test_results(const Function &function)
{
    const std::string &name = function.code->name;
    ViewOptions options;
    // The same on every computer.
    options.most = std::chrono::hours(1);
    const Expected full = write(function, options);
    check(full.detail == View::Detail::complete, name + ": it is not complete");
    {
        ViewJob job(make_order(function, options, long_time));
        check(!job.shown(), name + ": there is a view before one was taken");
        if (check(finish(job), name + ": it has no end"))
            is_same(job, full, name);
        check(job.problem().empty(), name + ": there is a problem: " + job.problem());
        job.cancel();
        check(!job.is_cancelled() && job.shown(), name + ": somebody cancels what is over");
    }
    ViewOptions none = options;
    none.most = milliseconds(0);
    const Expected hasty = write(function, none);
    check(hasty.detail == View::Detail::quick, name + ": it is not a quick view");
    {
        ViewJob job(make_order(function, none, 10 * long_time));
        if (check(finish(job), name + ": the quick view waits for its turn"))
            is_same(job, hasty, name + ", without time");
        check(job.problem().empty(), name + ": no time is a problem");
    }
    // The names for the full view come late, so that the quick one is there first.
    const Expected quick = write(function, options, make_quick_view);
    {
        ViewJob job(make_order(function, options, milliseconds(0)));
        std::vector<ViewJob::Request> requests;
        const bool has_both = wait_for(job,
                                       [&]
                                       {
                                           if (auto request = job.take_request())
                                               requests.push_back(std::move(*request));
                                           return requests.size() == 2;
                                       });
        if (!check(has_both, name + ": there is only one view"))
            return;
        check(!job.take_view(), name + ": there is a view without names");
        // Which one is which can be seen by the addresses only when they differ.
        std::sort(requests.begin(), requests.end(),
                  [](const ViewJob::Request &a, const ViewJob::Request &b)
                  { return a.number < b.number; });
        check(requests[0].addresses == full.addresses && requests[1].addresses == quick.addresses,
              name + ": names of other addresses are missing");
        job.give_names(requests[1].number, name_all(requests[1].addresses));
        check(wait_for(job, [&] { return job.take_view(); }), name + ": there is no quick view");
        is_same(job, quick, name + ", before the full one");
        check(job.is_working(), name + ": nobody waits for the full view");
        job.give_names(requests[0].number, name_all(requests[0].addresses));
        check(wait_for(job, [&] { return job.take_view(); }), name + ": there is no full view");
        is_same(job, full, name + ", after the quick one");
        check(wait_for(job, [&] { return !job.is_working(); }), name + ": the work goes on");
    }
    // The other way round, nobody needs the quick one anymore.
    {
        ViewJob job(make_order(function, options, milliseconds(0)));
        std::vector<ViewJob::Request> requests;
        check(wait_for(job,
                       [&]
                       {
                           if (auto request = job.take_request())
                           {
                               if (request->number == 0)
                                   job.give_names(0, name_all(request->addresses));
                               else
                                   requests.push_back(std::move(*request));
                           }
                           return !job.is_working();
                       }),
              name + ": it waits for names of a view that nobody needs");
        for (const ViewJob::Request &request : requests)
            job.give_names(request.number, name_all(request.addresses));
        check(job.take_view() && !job.take_view(), name + ": there is another view");
        is_same(job, full, name + ", alone");
    }
}

// Cancelled work has no view. This is not the same as one that is missing because of the time.
void test_cancelled(const Function &function)
{
    ViewOptions options;
    options.deadline.cancel();
    for (const bool is_full : {true, false})
        try
        {
            if (is_full)
                make_full_view(*function.code, function.signature, options);
            else
                make_quick_view(*function.code, function.signature, options);
            check(false, function.code->name + ": cancelled work has an end like any other");
        }
        catch (const OutOfTime &stop)
        {
            check(stop.is_cancelled, function.code->name + ": the time was over");
        }
}

// Whether something went wrong, and there was a quick view in spite of it.
bool test_problem(const Function &function, uint32_t passes)
{
    const std::string &name = function.code->name;
    ViewOptions options;
    options.most = std::chrono::hours(1);
    options.describe.explore.most_passes = passes;
    std::string problem;
    try
    {
        make_view(*function.code, function.signature, options);
    }
    catch (const std::runtime_error &error)
    {
        problem = error.what();
    }
    ViewJob job(make_order(function, options, milliseconds(0)));
    if (!check(finish(job), name + ": a problem has no end"))
        return false;
    check(job.problem() == problem,
          name + ": the problem is another one: " + job.problem() + " instead of " + problem);
    const ViewJob::Shown *shown = job.shown();
    if (problem.empty())
        check(shown && shown->detail == View::Detail::complete, name + ": there is no full view");
    else if (shown)
        check(shown->detail == View::Detail::quick, name + ": there is a full view");
    return !problem.empty() && shown;
}

// Everything ends soon after somebody has cancelled it, whatever the work does at that moment.
void test_end(const Function &function, Random random)
{
    const std::string &name = function.code->name;
    ViewOptions options;
    options.most = std::chrono::hours(1);
    std::optional<ViewJob> job;
    job.emplace(make_order(function, options, milliseconds(random.below(3))));
    const bool gives_names = random.happens(2);
    const Clock::time_point stop = Clock::now() + std::chrono::microseconds(random.below(4000));
    while (Clock::now() < stop)
    {
        if (gives_names)
            if (const auto request = job->take_request())
                job->give_names(request->number, name_all(request->addresses));
        job->take_view();
        std::this_thread::yield();
    }
    const Clock::time_point start = Clock::now();
    const uint32_t way = random.below(3);
    if (way == 0)
    {
        const std::string before = job->shown() ? to_text(job->shown()->text) : std::string();
        job->cancel();
        check(job->is_cancelled() || !job->is_working(), name + ": it is not cancelled");
        check(wait_for(*job, [&] { return !job->is_working(); }),
              name + ": it goes on after it was cancelled");
        check(before == (job->shown() ? to_text(job->shown()->text) : std::string()),
              name + ": the view is gone after the work was cancelled");
        check(job->problem().empty(), name + ": to cancel it is a problem");
    }
    else if (way == 1)
    {
        job->close();
        while (!job->has_ended() && Clock::now() < start + long_time)
            std::this_thread::sleep_for(milliseconds(1));
        check(job->has_ended(), name + ": it goes on after it was closed");
    }
    job.reset();
    check(Clock::now() - start < long_time / 2, name + ": it needs a long time to end");
}

// 32 MB, which is more than most systems give a thread.
size_t go_deep(size_t depth)
{
    volatile char place[1024];
    place[depth % sizeof place] = char(depth);
    return depth == 0 ? 0 : go_deep(depth - 1) + size_t(place[depth % sizeof place] != 0 ? 1 : 1);
}

void test_stack()
{
    size_t depth = 0;
    {
        const Thread thread([&] { depth = go_deep(32 * 1024); });
    }
    check(depth == 32 * 1024, "a thread has not enough stack");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        std::cerr << "usage: " << argv[0] << " DIRECTORY [FILE.code...]\n";
        return 2;
    }
    std::vector<std::filesystem::path> paths(argv + 2, argv + argc);
    const std::filesystem::path root = argv[1];
    for (const char *part : {"obfuscated", "pair", "samples/o0", "samples/o2"})
        for (const auto &entry : std::filesystem::directory_iterator(root / part))
            if (entry.path().extension() == ".code")
                paths.push_back(entry.path());
    std::sort(paths.begin(), paths.end());

    test_stack();
    std::vector<Function> functions;
    for (const std::filesystem::path &path : paths)
        functions.push_back(read_function(path));
    check(functions.size() >= 50,
          "there are only " + std::to_string(functions.size()) + " functions");

    std::atomic<size_t> next{0}, with_quick{0};
    const auto run = [&]
    {
        for (size_t number; (number = next++) < functions.size();)
        {
            test_results(functions[number]);
            test_cancelled(functions[number]);
            for (uint32_t passes : {0, 1, 2})
                with_quick += test_problem(functions[number], passes);
            for (uint64_t seed = 0; seed < 40; ++seed)
                test_end(functions[number], {mix(number * 1000 + seed)});
        }
    };
    std::vector<std::thread> threads;
    for (uint32_t count = 0; count < 4; ++count)
        threads.emplace_back(run);
    for (std::thread &thread : threads)
        thread.join();
    check(with_quick != 0, "no quick view takes the place of one with a problem");
    std::cout << functions.size() << " functions, " << with_quick
              << " quick views in spite of a problem, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}
