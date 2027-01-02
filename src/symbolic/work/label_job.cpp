#include "label_job.hpp"
#include <utility>

namespace chernobog::symbolic
{
const char *name_of(ViewLabels::Stage stage)
{
    switch (stage)
    {
    case ViewLabels::Stage::counted:
        return "counted";
    case ViewLabels::Stage::followed:
        return "followed";
    case ViewLabels::Stage::searched:
        return "searched";
    }
    return "";
}

std::optional<Labelled> find_label(const Labels &labels, const Line &line)
{
    if (line.is_start)
        return labels.start;
    if (line.node)
        return labels.nodes.at(*line.node);
    if (line.ways.empty())
        return std::nullopt;
    std::vector<const Labelled *> ways;
    for (const Ways::Way &way : line.ways)
        ways.push_back(&labels.ways.at(way));
    return join_labels(ways);
}

LabelJob::LabelJob(std::unique_ptr<View> view)
    : view_(std::move(view)), thread_(std::make_unique<Thread>([this] { run(); }))
{
}

LabelJob::~LabelJob() { close(); }

// ---- The side of the owner ----

void LabelJob::start(Work work)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (deadline_)
        deadline_->cancel();
    deadline_.emplace();
    next_work_ = std::move(work);
    // They are from what nobody wants anymore.
    next_.reset();
    problem_.clear();
    is_working_ = true;
    changed_.notify_all();
}

bool LabelJob::take()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!next_)
        return false;
    shown_ = std::move(next_);
    return true;
}

bool LabelJob::is_working() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return is_working_;
}

std::string LabelJob::problem() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return problem_;
}

void LabelJob::wait(std::chrono::milliseconds most) const
{
    std::unique_lock<std::mutex> lock(mutex_);
    changed_.wait_for(lock, most, [&] { return next_ || !is_working_; });
}

void LabelJob::cancel()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (deadline_)
        deadline_->cancel();
    // It has not begun.
    if (next_work_)
    {
        next_work_ = nullptr;
        deadline_.reset();
        is_working_ = false;
    }
}

void LabelJob::close()
{
    cancel();
    const std::lock_guard<std::mutex> lock(mutex_);
    is_closed_ = true;
    changed_.notify_all();
}

bool LabelJob::has_ended() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return has_ended_;
}

// ---- The side of the work ----

void LabelJob::run()
{
    std::unique_lock<std::mutex> lock(mutex_);
    while (true)
    {
        changed_.wait(lock, [&] { return is_closed_ || next_work_; });
        if (is_closed_)
            break;
        const Work work = std::exchange(next_work_, nullptr);
        const Deadline deadline = *deadline_;
        lock.unlock();

        std::string problem;
        try
        {
            view_->description.model->terms.deadline = deadline;
            work(*view_, deadline,
                 [&](ViewLabels labels)
                 {
                     auto found = std::make_unique<const ViewLabels>(std::move(labels));
                     const std::lock_guard<std::mutex> inner(mutex_);
                     // Nobody wants them when other work waits.
                     if (deadline.is_cancelled())
                         return;
                     std::swap(next_, found);
                     changed_.notify_all();
                 });
        }
        catch (const OutOfTime &)
        {
        }
        catch (const std::exception &error)
        {
            problem = error.what();
        }

        lock.lock();
        if (next_work_)
            continue;
        problem_ = std::move(problem);
        is_working_ = false;
        deadline_.reset();
        changed_.notify_all();
    }
    lock.unlock();
    view_.reset();
    lock.lock();
    has_ended_ = true;
}
} // namespace chernobog::symbolic
