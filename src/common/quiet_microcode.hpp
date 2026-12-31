#pragma once

namespace chernobog
{
// While one of these exists, Chernobog leaves microcode and the flowcharts of functions as
// Hex-Rays makes them. A reader that wants to know what the processor does needs this. All of
// it happens in the main thread.
class QuietMicrocode
{
  public:
    QuietMicrocode() { ++count_; }
    ~QuietMicrocode() { --count_; }
    QuietMicrocode(const QuietMicrocode &) = delete;
    QuietMicrocode &operator=(const QuietMicrocode &) = delete;

    static bool is_active() { return count_ != 0; }

  private:
    static inline int count_ = 0;
};
} // namespace chernobog
