// The views of functions that other threads make: the same ones as without threads, in the right
// order, and an end whenever somebody wants it. Their labels come from a thread, too.
//
//     chernobog_symbolic_job_tests tests/fixtures/symbolic [FILE.code...]
//
// also takes other functions.
#include "symbolic/code/builder.hpp"
#include "symbolic/code/fixed.hpp"
#include "symbolic/code/text.hpp"
#include "symbolic/print/find.hpp"
#include "symbolic/work/label_job.hpp"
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

// The same function, called with its own address and with a number that somebody has chosen.
Function fix_inputs(const Function &function)
{
    Code code = *function.code;
    code.name += " with values";
    for (const char *name : {"rdi", "rsi"})
        for (const Register &each : function.code->registers)
            if (each.name == name)
            {
                Fixed fixed;
                fixed.place = each.place;
                fixed.value.is_address = each.name == "rdi";
                fixed.value.number = Number(64, fixed.value.is_address ? code.start : 2);
                fix_value(code, fixed);
            }
    return {std::make_shared<const Code>(std::move(code)), function.signature};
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
    std::string text, formulas;
    std::vector<uint64_t> addresses;
};

// What a job does, one step after the other.
using Make = View (*)(const Code &, const Signature &, const ViewOptions &);
Expected write(const Function &function, const ViewOptions &options, Make make = make_view)
{
    View view = make(*function.code, function.signature, options);
    Expected expected{view.detail, {}, {}, list_addresses(*function.code, view.outline)};
    Text text = write_text(*view.description.code, view.outline, function.signature,
                           name_all(expected.addresses));
    std::vector<Line> lines = write_detail(view.detail);
    check(text.fixed.size() == (function.code->fixed.empty() ? 0 : 1),
          function.code->name + ": the text tells nothing about fixed values");
    lines.insert(lines.end(), text.fixed.begin(), text.fixed.end());
    for (Line &line :
         write_assumptions(list_assumptions(*view.description.model, view.outline, text)))
        lines.push_back(std::move(line));
    lines.insert(lines.end(), text.lines.begin(), text.lines.end());
    text.lines = std::move(lines);
    text.fixed.clear();
    expected.text = to_text(text);
    expected.formulas =
        write_formulas(*view.description.code, view.outline, function.signature, text).text;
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

// The variables of a text, and how many of them get a value from an instruction.
std::atomic<size_t> variables{0}, with_source{0};
// The lines of their notes count the comments in front of the text, too.
bool has_variables(const ViewJob::Shown &shown)
{
    for (const auto &[name, note] : shown.variables)
    {
        const auto lines = find_variable(shown.text, name);
        if (!lines)
            return false;
        for (const VariableNote::Source &each : note.sources)
            if (each.lines.empty() != (note.kind == Outline::Variable::Kind::parameter) ||
                !std::includes(lines->set.begin(), lines->set.end(), each.lines.begin(),
                               each.lines.end()))
                return false;
        ++variables;
        with_source += !note.sources.empty();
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
           check(shown->formulas.text == expected.formulas, name + ": it has other formulas") &&
           check(shown->formulas.conditions.size() == shown->text.lines.size(),
                 name + ": the formulas belong to other lines") &&
           check(shown->text.variables.empty() &&
                     std::all_of(shown->text.lines.begin(), shown->text.lines.end(),
                                 [](const Line &line) { return line.given.empty(); }) &&
                     std::all_of(shown->formulas.symbols.begin(), shown->formulas.symbols.end(),
                                 [](const Formulas::Symbol &symbol) { return !symbol.term; }),
                 name + ": it has terms that are gone") &&
           check(has_variables(*shown), name + ": a variable gets its value in other lines");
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

// A function that writes to a place whose value somebody wants to be always the same.
void test_overwritten()
{
    Code code;
    code.name = "overwrites";
    code.architecture = "test";
    code.start = 0x1000;
    code.register_bytes = 8;
    code.registers.push_back({{0, 8}, "rsp", false});
    Block &block = code.blocks.emplace_back();
    block.marks = {{0x1000, 8, 0}};
    Builder b(code, block);
    b.store(b.address(0x5000), b.number(32, 1));
    block.marks.push_back({0x1008, 8, uint32_t(b.count())});
    b.store(b.address(0x5010), b.load(b.address(0x5004), 32));
    b.write(0, b.move(b.read({0, 8}), 8));
    block.end = Block::End::computed;
    block.value = b.load(b.read({0, 8}), 64);
    check_code(code);
    // The first place is written to, and the next one is only close to it.
    for (const uint64_t address : {0x5000, 0x5003, 0x5004, 0x500d, 0x5014, 0x4ffc})
        for (const bool is_constant : {true, false})
        {
            Function function{nullptr, {}};
            Code changed = code;
            Fixed fixed;
            fixed.kind = is_constant ? Fixed::Kind::constant : Fixed::Kind::memory;
            fixed.address = address;
            fixed.value.number = Number(32, 1);
            fix_value(changed, fixed);
            function.code = std::make_shared<const Code>(std::move(changed));
            ViewJob job(make_order(function, {}, milliseconds(0)));
            const std::string name = "a value at " + std::to_string(address);
            if (!check(finish(job), name + " has no end"))
                continue;
            const uint64_t place = address < 0x5004 ? 0x1000 : 0x1008;
            const bool is_written =
                is_constant && address != 0x5004 && address != 0x5014 && address != 0x4ffc;
            std::ostringstream problem;
            if (is_written)
                problem << "the function itself can change the value at 0x" << std::hex << address
                        << ", at 0x" << place << ", so it can only be fixed at the start";
            check(job.problem() == problem.str() && (job.shown() != nullptr) == !is_written,
                  name + " has another problem: " + job.problem());
        }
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

// The view itself, for more work on it.
std::unique_ptr<View> take_source(const Function &function)
{
    const std::string &name = function.code->name;
    ViewOptions options;
    options.most = std::chrono::hours(1);
    ViewJob job(make_order(function, options, long_time));
    check(!job.take_source(), name + ": a view is there before it was made");
    const bool has_ended =
        wait_for(job,
                 [&]
                 {
                     if (const auto request = job.take_request())
                         job.give_names(request->number, name_all(request->addresses));
                     return !job.is_working();
                 });
    check(has_ended && !job.take_source(), name + ": it gives a view that nobody has taken");
    job.take_view();
    std::unique_ptr<View> view = job.take_source();
    if (!check(view != nullptr && !job.take_source(), name + ": a view is there once"))
        return nullptr;
    const Text text = write_text(*view->description.code, view->outline, function.signature,
                                 name_all(list_addresses(*function.code, view->outline)));
    const std::string shown = to_text(job.shown()->text);
    const std::string again = to_text(text);
    check(shown.size() >= again.size() &&
              shown.compare(shown.size() - again.size(), again.size(), again) == 0,
          name + ": it gives another view than the one that was shown");
    return view;
}

// Labels that only say which work made them.
ViewLabels make_labels(uint64_t number)
{
    ViewLabels labels;
    labels.labels.start.count = number;
    return labels;
}
uint64_t number_of(const LabelJob &job)
{
    return job.shown() ? job.shown()->labels.start.count : 0;
}

template <typename Condition> bool wait_for(const LabelJob &job, const Condition &is_there)
{
    const Clock::time_point end = Clock::now() + long_time;
    while (!is_there())
    {
        if (Clock::now() > end)
            return false;
        job.wait(milliseconds(1));
        std::this_thread::yield();
    }
    return true;
}

// As long as nobody cancels it. Then it has labels that are too late.
void work_until_cancelled(const View &view, const Deadline &deadline,
                          const LabelJob::Publish &publish)
{
    while (!deadline.is_cancelled())
        std::this_thread::yield();
    check(view.description.model->terms.deadline.is_cancelled(),
          "the terms of a view do not know that the work is cancelled");
    publish(make_labels(1000));
    deadline.check();
}

void test_label_job(const Function &function)
{
    std::unique_ptr<View> view = take_source(function);
    if (!view)
        return;
    const View *const place = view.get();
    LabelJob job(std::move(view));
    check(!job.is_working() && !job.take() && !job.shown(), "labels are there without work");

    // One after the other. Nobody has to take all of them.
    std::atomic<uint32_t> allowed{0};
    job.start(
        [&](const View &given, const Deadline &, const LabelJob::Publish &publish)
        {
            check(&given == place, "the work gets another view");
            for (uint32_t number = 1; number <= 4; ++number)
            {
                while (allowed < number)
                    std::this_thread::yield();
                publish(make_labels(number));
            }
            while (allowed < 5)
                std::this_thread::yield();
        });
    check(job.is_working() && !job.take(), "labels are there before the work");
    allowed = 1;
    check(wait_for(job, [&] { return job.take(); }) && number_of(job) == 1 && !job.take(),
          "the first labels do not come");
    allowed = 4;
    check(wait_for(job, [&] { return job.take() && number_of(job) == 4; }),
          "the last labels do not come");
    check(job.is_working(), "the work is over too early");
    allowed = 5;
    check(wait_for(job, [&] { return !job.is_working(); }) && !job.take() && number_of(job) == 4,
          "the labels do not stay after the end of the work");

    // Other work takes its place at once. What the old one still says does not count.
    job.start(work_until_cancelled);
    std::this_thread::sleep_for(milliseconds(2));
    job.start(
        [](const View &given, const Deadline &deadline, const LabelJob::Publish &publish)
        {
            check(!deadline.is_cancelled() &&
                      !given.description.model->terms.deadline.is_cancelled(),
                  "new work is cancelled from the start");
            publish(make_labels(5));
        });
    check(number_of(job) == 4, "the old labels are gone before there are others");
    check(wait_for(job, [&] { return !job.is_working(); }) && job.take() && number_of(job) == 5 &&
              job.problem().empty(),
          "other work does not take the place of the old one");

    // Labels that nobody has taken are gone when something else is wanted.
    job.start([](const View &, const Deadline &, const LabelJob::Publish &publish)
              { publish(make_labels(6)); });
    check(wait_for(job, [&] { return !job.is_working(); }), "short work has no end");
    job.start(work_until_cancelled);
    check(!job.take() && number_of(job) == 5,
          "labels of the old work come after the new one began");
    job.cancel();
    check(wait_for(job, [&] { return !job.is_working(); }) && !job.take() &&
              job.problem().empty() && number_of(job) == 5,
          "labels come from work that was cancelled");

    // What goes wrong is there until the next work.
    job.start(
        [](const View &, const Deadline &, const LabelJob::Publish &publish)
        {
            publish(make_labels(7));
            throw std::runtime_error("no reason");
        });
    check(wait_for(job, [&] { return !job.is_working(); }) && job.problem() == "no reason" &&
              job.take() && number_of(job) == 7,
          "nobody knows what went wrong: " + job.problem());
    job.start(work_until_cancelled);
    check(job.is_working() && job.problem().empty(), "an old problem is still there");

    job.close();
    const Clock::time_point start = Clock::now();
    while (!job.has_ended() && Clock::now() < start + long_time)
        std::this_thread::sleep_for(milliseconds(1));
    check(job.has_ended(), "labels go on after they were closed");
}

// It ends at any moment, also before it has begun.
void test_label_end(const Function &function, Random random)
{
    std::unique_ptr<View> view = take_source(function);
    if (!view)
        return;
    LabelJob job(std::move(view));
    for (uint32_t count = random.below(4); count != 0; --count)
    {
        job.start(random.happens(2)
                      ? LabelJob::Work(work_until_cancelled)
                      : [](const View &, const Deadline &, const LabelJob::Publish &publish)
                      { publish(make_labels(1)); });
        if (random.happens(2))
            std::this_thread::sleep_for(std::chrono::microseconds(random.below(300)));
        if (random.happens(3))
        {
            job.cancel();
            check(wait_for(job, [&] { return !job.is_working(); }),
                  "labels go on after they were cancelled");
        }
        job.take();
        check(number_of(job) <= 1, "there are labels from work that was cancelled");
    }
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
    {
        functions.push_back(read_function(path));
        if (path.parent_path().filename() == "o2")
            functions.push_back(fix_inputs(functions.back()));
    }
    test_overwritten();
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
            // The largest ones take long, and the labels are not different for them.
            if (functions[number].code->blocks.size() > 20)
                continue;
            test_label_job(functions[number]);
            for (uint64_t seed = 0; seed < 8; ++seed)
                test_label_end(functions[number], {mix(number * 1000 + seed + 500)});
        }
    };
    std::vector<std::thread> threads;
    for (uint32_t count = 0; count < 4; ++count)
        threads.emplace_back(run);
    for (std::thread &thread : threads)
        thread.join();
    check(with_quick != 0, "no quick view takes the place of one with a problem");
    check(with_source >= 400, "only " + std::to_string(with_source) + " variables have a source");
    std::cout << functions.size() << " functions, " << with_quick
              << " quick views in spite of a problem, " << with_source << " of " << variables
              << " variables with a source, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}
