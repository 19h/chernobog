#pragma once
#include <functional>

namespace chernobog::symbolic
{
// A thread whose stack is as large as that of a program. Long terms need more than the 512 KB that
// a thread of the standard library has on some systems.
class Thread
{
  public:
    // What `work` throws ends the program. Throws std::runtime_error when the system has no more
    // threads.
    explicit Thread(std::function<void()> work);
    // Waits for its end.
    ~Thread();
    Thread(const Thread &) = delete;
    Thread &operator=(const Thread &) = delete;

  private:
    // A handle of the system.
    void *handle_ = nullptr;
};
} // namespace chernobog::symbolic
