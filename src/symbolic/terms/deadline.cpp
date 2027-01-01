#include "deadline.hpp"
#include <algorithm>
#include <system_error>
#include <utility>

namespace chernobog::symbolic
{
OutOfTime::OutOfTime(bool cancelled)
    : std::runtime_error(cancelled ? "the work was cancelled" : "the time is over"),
      is_cancelled(cancelled)
{
}

Deadline::Deadline() : shared_(std::make_shared<Shared>()) {}

Deadline Deadline::within(Clock::duration most) const
{
    Deadline part = *this;
    const Clock::time_point now = Clock::now();
    if (most < end_ - now)
        part.end_ = now + most;
    return part;
}

Deadline Deadline::without_end() const
{
    Deadline part = *this;
    part.end_ = Clock::time_point::max();
    part.can_end_ = false;
    return part;
}

Deadline Deadline::after_checks(uint64_t count)
{
    Deadline result;
    result.shared_->checks_left = count;
    return result;
}

void Deadline::cancel() const
{
    const std::lock_guard<std::mutex> lock(shared_->mutex);
    if (shared_->is_cancelled.exchange(true))
        return;
    for (Interrupt *const each : shared_->interrupts)
        each->begin();
}

bool Deadline::is_over() const
{
    if (const uint64_t left = shared_->checks_left; can_end_ && left != without_limit)
    {
        if (left == 0)
            return true;
        shared_->checks_left = left - 1;
    }
    return is_cancelled() || (has_end() && Clock::now() >= end_);
}

void Deadline::check() const
{
    if (is_over())
        throw OutOfTime(is_cancelled());
}

std::chrono::milliseconds Deadline::limit(std::chrono::milliseconds most) const
{
    if (is_over())
        return std::chrono::milliseconds(0);
    if (!has_end())
        return most;
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end_ - Clock::now());
    return std::max(std::chrono::milliseconds(0), std::min(most, left));
}

Deadline::Interrupt::Interrupt(const Deadline &deadline, std::function<void()> function)
    : shared_(deadline.shared_), function_(std::move(function))
{
    const std::lock_guard<std::mutex> lock(shared_->mutex);
    place_ = shared_->interrupts.insert(shared_->interrupts.end(), this);
}

Deadline::Interrupt::~Interrupt()
{
    {
        const std::lock_guard<std::mutex> lock(shared_->mutex);
        shared_->interrupts.erase(place_);
        has_ended_ = true;
    }
    ended_.notify_all();
    if (repeats_.joinable())
        repeats_.join();
}

void Deadline::Interrupt::begin()
{
    function_();
    const auto repeat = [this]
    {
        constexpr std::chrono::milliseconds pause(10);
        std::unique_lock<std::mutex> lock(shared_->mutex);
        while (!ended_.wait_for(lock, pause, [this] { return has_ended_; }))
            function_();
    };
    try
    {
        repeats_ = std::thread(repeat);
    }
    catch (const std::system_error &)
    {
        // The first call is enough nearly always, and the work has limits of its own.
    }
}
} // namespace chernobog::symbolic
