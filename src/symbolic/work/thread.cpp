#include "thread.hpp"
#include <memory>
#include <stdexcept>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
// After it.
#include <process.h>
#else
#include <pthread.h>
#endif

namespace chernobog::symbolic
{
namespace
{
using Work = std::function<void()>;

// Memory is only used for what the thread needs of it.
constexpr size_t stack_bytes = size_t(64) << 20;

void run(void *given) noexcept
{
    const std::unique_ptr<Work> work(static_cast<Work *>(given));
    (*work)();
}

#ifdef _WIN32
unsigned __stdcall start(void *given)
{
    run(given);
    return 0;
}
#else
extern "C" void *start_symbolic_thread(void *given)
{
    run(given);
    return nullptr;
}
#endif
} // namespace

Thread::Thread(Work work)
{
    auto given = std::make_unique<Work>(std::move(work));
#ifdef _WIN32
    handle_ =
        reinterpret_cast<void *>(_beginthreadex(nullptr, unsigned(stack_bytes), start, given.get(),
                                                STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr));
    const bool has_started = handle_ != nullptr;
#else
    auto thread = std::make_unique<pthread_t>();
    pthread_attr_t attributes;
    bool has_started = pthread_attr_init(&attributes) == 0;
    if (has_started)
    {
        has_started =
            pthread_attr_setstacksize(&attributes, stack_bytes) == 0 &&
            pthread_create(thread.get(), &attributes, start_symbolic_thread, given.get()) == 0;
        pthread_attr_destroy(&attributes);
    }
    if (has_started)
        handle_ = thread.release();
#endif
    if (!has_started)
        throw std::runtime_error("the system has no thread for this work");
    // The thread deletes it.
    given.release();
}

Thread::~Thread()
{
#ifdef _WIN32
    WaitForSingleObject(handle_, INFINITE);
    CloseHandle(handle_);
#else
    const std::unique_ptr<pthread_t> thread(static_cast<pthread_t *>(handle_));
    // This can only fail for a thread that is none.
    static_cast<void>(pthread_join(*thread, nullptr));
#endif
}
} // namespace chernobog::symbolic
