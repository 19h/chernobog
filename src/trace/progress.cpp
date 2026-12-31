#include "progress.hpp"
#include <algorithm>
#include <exception>
#include <mutex>
#include <system_error>
#include <thread>
#include <vector>

#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace chernobog::trace
{
namespace
{
constexpr size_t most_threads = 8;
} // namespace

Cleanup::~Cleanup()
{
#ifdef __GLIBC__
    if (std::chrono::steady_clock::now() - start_ >= std::chrono::milliseconds(100))
        malloc_trim(0);
#endif
}

void for_each_parallel(size_t count, const std::function<void(size_t)> &work)
{
    std::atomic<size_t> next{0};
    std::exception_ptr error;
    std::mutex mutex;
    const auto run = [&]
    {
        try
        {
            for (size_t number; (number = next.fetch_add(1)) < count;)
                work(number);
        }
        catch (...)
        {
            next.store(count);
            const std::lock_guard<std::mutex> lock(mutex);
            if (!error)
                error = std::current_exception();
        }
    };
    const size_t available = std::max(1u, std::thread::hardware_concurrency());
    std::vector<std::thread> threads;
    threads.reserve(most_threads);
    try
    {
        for (size_t helper = 1; helper < std::min({count, available, most_threads}); ++helper)
            threads.emplace_back(run);
    }
    catch (const std::system_error &)
    {
        // Fewer threads take longer, but they do the same.
    }
    run();
    for (std::thread &thread : threads)
        thread.join();
    if (error)
        std::rethrow_exception(error);
}
} // namespace chernobog::trace
