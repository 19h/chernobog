#pragma once
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace chernobog::symbolic
{
// Work that ended in the middle. What it has changed is still right, but not complete.
class OutOfTime : public std::runtime_error
{
  public:
    explicit OutOfTime(bool cancelled);
    // Nobody wants a result anymore, also no simpler one.
    const bool is_cancelled;
};

// When work has to end. Copies belong together: when one is cancelled, all of them are.
class Deadline
{
  public:
    class Interrupt;

  private:
    struct Shared
    {
        std::atomic<bool> is_cancelled{false};
        // For tests: how often somebody can still ask before the time is over.
        std::atomic<uint64_t> checks_left{without_limit};
        std::mutex mutex;
        std::list<Interrupt *> interrupts;
    };
    static constexpr uint64_t without_limit = ~uint64_t(0);

  public:
    using Clock = std::chrono::steady_clock;

    // No end, unless somebody cancels it.
    Deadline();

    // For a part of the work. It ends after `most`, or when everything does.
    Deadline within(Clock::duration most) const;
    // For work without which there is no result at all. Only `cancel` ends it.
    Deadline without_end() const;
    // Ends when somebody has looked at it this often, at the same place with every run.
    static Deadline after_checks(uint64_t count);

    // Any thread can call this.
    void cancel() const;
    bool is_cancelled() const { return shared_->is_cancelled; }
    bool is_over() const;
    // Throws `OutOfTime`.
    void check() const;
    // How much of `most` is left, and nothing after the end.
    std::chrono::milliseconds limit(std::chrono::milliseconds most) const;

    // While it lives, `cancel` calls a function that ends what cannot look at a deadline. After
    // that, another thread calls it again and again, because Z3 forgets that it has to stop when
    // it is just about to begin.
    class Interrupt
    {
      public:
        Interrupt(const Deadline &deadline, std::function<void()> function);
        ~Interrupt();
        Interrupt(const Interrupt &) = delete;
        Interrupt &operator=(const Interrupt &) = delete;

      private:
        friend class Deadline;
        // With the mutex.
        void begin();

        const std::shared_ptr<Shared> shared_;
        const std::function<void()> function_;
        std::list<Interrupt *>::iterator place_;
        bool has_ended_ = false;
        std::condition_variable ended_;
        std::thread repeats_;
    };

  private:
    bool has_end() const { return end_ != Clock::time_point::max(); }

    std::shared_ptr<Shared> shared_;
    Clock::time_point end_ = Clock::time_point::max();
    bool can_end_ = true;
};
} // namespace chernobog::symbolic
