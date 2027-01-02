#include "view_job.hpp"
#include <algorithm>
#include <iterator>

namespace chernobog::symbolic
{
namespace
{
std::vector<std::pair<const char *, size_t>> count_parts(const View &view, const Text &text)
{
    size_t impossible = 0, unknown = 0;
    for (const Block &block : view.description.code->blocks)
        for (const Block::Target &target : block.targets)
            impossible += target.is_impossible;
    for (const auto &[way, answer] : view.description.answers)
        unknown += answer == Answer::unknown;
    return {{"jumps", text.jumps},
            {"splits", view.description.splits},
            {"questions", view.description.questions},
            {"impossible_ways", impossible},
            {"unknown_ways", unknown},
            {"hidden_stores", view.outline.hidden_stores},
            {"hidden_conditions", view.outline.hidden_conditions},
            {"older_memories", view.outline.older_memories}};
}
} // namespace

ViewJob::ViewJob(Order order)
    : order_(std::move(order)), thread_(std::make_unique<Thread>([this] { run(); }))
{
}

ViewJob::~ViewJob() { close(); }

// ---- The side of the owner ----

std::optional<ViewJob::Request> ViewJob::take_request()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    for (Part &part : parts_)
        if (part.request)
        {
            std::optional<Request> taken = std::move(part.request);
            part.request.reset();
            return taken;
        }
    return std::nullopt;
}

void ViewJob::give_names(uint32_t request, Names names)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    parts_.at(request).names = std::move(names);
    changed_.notify_all();
}

bool ViewJob::take_view()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!next_)
        return false;
    if (shown_)
        old_.push_back(std::move(shown_));
    shown_ = std::move(next_);
    changed_.notify_all();
    return true;
}

std::unique_ptr<View> ViewJob::take_source()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return is_working_ || next_ ? nullptr : std::move(source_);
}

bool ViewJob::is_working() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return is_working_;
}

std::string ViewJob::problem() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!parts_[full].problem.empty())
        return parts_[full].problem;
    // Nobody misses the quick view when there is a full one.
    return is_working_ || has_full_ ? std::string() : parts_[quick].problem;
}

bool ViewJob::has_news() const
{
    return next_ || !is_working_ ||
           std::any_of(parts_.begin(), parts_.end(),
                       [](const Part &part) { return part.request.has_value(); });
}

void ViewJob::wait(std::chrono::milliseconds most) const
{
    std::unique_lock<std::mutex> lock(mutex_);
    changed_.wait_for(lock, most, [&] { return has_news(); });
}

void ViewJob::cancel()
{
    if (!is_working())
        return;
    for (const Deadline &deadline : deadlines_)
        deadline.cancel();
    // Somebody can just have looked at the deadline, and begin to wait now.
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_.notify_all();
}

void ViewJob::close()
{
    cancel();
    const std::lock_guard<std::mutex> lock(mutex_);
    is_closed_ = true;
    if (shown_)
        old_.push_back(std::move(shown_));
    changed_.notify_all();
}

bool ViewJob::has_ended() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return has_ended_;
}

// ---- The side of the work ----

void ViewJob::run()
{
    std::unique_ptr<Thread> helper;
    try
    {
        helper = std::make_unique<Thread>(
            [this]
            {
                if (wait_for_turn())
                    make(quick);
            });
    }
    catch (const std::exception &)
    {
        // One thread takes longer for both, but does the same.
    }
    make(full);
    if (!helper && wait_for_turn())
        make(quick);
    helper.reset();

    std::unique_lock<std::mutex> lock(mutex_);
    is_working_ = false;
    changed_.notify_all();
    while (!has_ended_)
    {
        changed_.wait(lock, [&] { return is_closed_ || !old_.empty(); });
        std::vector<std::unique_ptr<const Shown>> old = std::move(old_);
        old_.clear();
        const bool is_last = is_closed_;
        std::unique_ptr<View> source;
        if (is_last)
        {
            // Nobody can take them anymore.
            source = std::move(source_);
            if (next_)
                old.push_back(std::move(next_));
        }
        lock.unlock();
        old.clear();
        source.reset();
        lock.lock();
        has_ended_ = is_last;
    }
}

// Whether a quick view is needed: when the full one does not come, or takes long.
bool ViewJob::wait_for_turn()
{
    std::unique_lock<std::mutex> lock(mutex_);
    changed_.wait_for(lock, order_.patience,
                      [&] { return parts_[full].is_over || deadlines_[quick].is_cancelled(); });
    return !has_full_ && !deadlines_[quick].is_cancelled();
}

void ViewJob::make(Kind kind)
{
    std::string problem;
    try
    {
        ViewOptions options = order_.options;
        options.deadline = deadlines_[kind];
        std::unique_ptr<View> view;
        if (kind == quick)
            view = std::make_unique<View>(make_quick_view(*order_.code, order_.signature, options));
        else if (std::optional<View> made = make_full_view(*order_.code, order_.signature, options))
            view = std::make_unique<View>(std::move(*made));
        if (view)
        {
            std::unique_ptr<const Shown> shown =
                write(*view, ask(kind, list_addresses(*view->description.code, view->outline)));
            if (kind == full)
                deadlines_[quick].cancel();
            const std::lock_guard<std::mutex> lock(mutex_);
            has_full_ |= kind == full;
            if (kind == full || !has_full_)
            {
                std::swap(next_, shown);
                // The memory of the other one goes back when the lock is open again.
                std::swap(source_, view);
            }
            if (shown)
                old_.push_back(std::move(shown));
        }
    }
    catch (const OutOfTime &)
    {
        // Somebody has cancelled it, or the full view is there.
    }
    catch (const std::exception &error)
    {
        problem = error.what();
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    parts_[kind].is_over = true;
    parts_[kind].problem = std::move(problem);
    changed_.notify_all();
}

Names ViewJob::ask(Kind kind, std::vector<uint64_t> addresses)
{
    std::unique_lock<std::mutex> lock(mutex_);
    Part &part = parts_[kind];
    part.request = Request{kind, std::move(addresses)};
    changed_.notify_all();
    changed_.wait(lock, [&] { return part.names || deadlines_[kind].is_cancelled(); });
    part.request.reset();
    deadlines_[kind].check();
    return std::move(*part.names);
}

std::unique_ptr<ViewJob::Shown> ViewJob::write(View &view, const Names &names) const
{
    auto shown = std::make_unique<Shown>();
    shown->detail = view.detail;
    shown->text = write_text(*view.description.code, view.outline, order_.signature, names);
    shown->assumed = list_assumptions(*view.description.model, view.outline, shown->text);
    shown->counts = count_parts(view, shown->text);
    std::vector<Line> comments = write_detail(view.detail);
    for (Line &line : shown->text.fixed)
        comments.push_back(std::move(line));
    shown->text.fixed.clear();
    for (Line &line : write_assumptions(shown->assumed))
        comments.push_back(std::move(line));
    shown->text.lines.insert(shown->text.lines.begin(), std::make_move_iterator(comments.begin()),
                             std::make_move_iterator(comments.end()));
    shown->variables =
        list_variables(*view.description.code, view.outline, order_.signature, shown->text);
    shown->formulas =
        write_formulas(*view.description.code, view.outline, order_.signature, shown->text);
    // The outline is gone when somebody looks at the text.
    for (Formulas::Symbol &symbol : shown->formulas.symbols)
        symbol.term = nullptr;
    shown->text.variables.clear();
    for (Line &line : shown->text.lines)
        line.given.clear();
    shown->time =
        std::chrono::duration_cast<std::chrono::microseconds>(Deadline::Clock::now() - start_);
    return shown;
}
} // namespace chernobog::symbolic
