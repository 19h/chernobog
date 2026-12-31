#pragma once
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <utility>

namespace chernobog::trace
{
// Thrown by an operation that was cancelled. It has published nothing.
struct Cancelled
{
};

// Connects a long operation with the thread that waits for it.
class Progress
{
  public:
    // Can be called from every thread. The operation then throws Cancelled.
    void cancel() { cancelled_.store(true, std::memory_order_relaxed); }
    bool is_cancelled() const { return cancelled_.load(std::memory_order_relaxed); }
    uint64_t done() const { return done_.load(std::memory_order_relaxed); }
    // Zero while it is not known.
    uint64_t total() const { return total_.load(std::memory_order_relaxed); }

    void start(uint64_t total)
    {
        done_.store(0, std::memory_order_relaxed);
        total_.store(total, std::memory_order_relaxed);
    }
    void advance(uint64_t amount) { done_.fetch_add(amount, std::memory_order_relaxed); }

    // These accept that nobody waits.
    static void check(const Progress *progress)
    {
        if (progress && progress->is_cancelled())
            throw Cancelled();
    }
    static void step(Progress *progress, uint64_t amount)
    {
        check(progress);
        if (progress)
            progress->advance(amount);
    }

  private:
    std::atomic<bool> cancelled_{false};
    std::atomic<uint64_t> done_{0}, total_{0};
};

// Gives memory that was freed back to the system at the end of a long operation.
// The library of C keeps it, for each thread that has used some, and after a walk
// through a whole recording that can be more than everything that is still used.
class Cleanup
{
  public:
    Cleanup() = default;
    ~Cleanup();
    Cleanup(const Cleanup &) = delete;
    Cleanup &operator=(const Cleanup &) = delete;

  private:
    std::chrono::steady_clock::time_point start_ = std::chrono::steady_clock::now();
};

// Starts an operation in a thread of its own, and cleans up after it.
template <class Work> auto start_job(Work work)
{
    return std::async(std::launch::async,
                      [work = std::move(work)]() mutable
                      {
                          const Cleanup cleanup;
                          return work();
                      });
}

// Calls `work` for every number below `count`, in several threads when there is
// enough to do. After an exception no more work starts, and the first exception
// is thrown again.
void for_each_parallel(size_t count, const std::function<void(size_t)> &work);
} // namespace chernobog::trace
