#pragma once
#include "arguments.hpp"
#include "trace/report.hpp"
#include <condition_variable>
#include <mutex>
#include <thread>

namespace chernobog::trace::cli
{
// Rows in the chosen format.
std::string render(const Table &table, Format format);
// A single object as text or JSON.
std::string render(const Value &object, Format format);
// One row after the other, as CSV or lines of JSON. The header can be empty.
std::string render_header(const std::vector<std::string> &columns, Format format);
void append_row(const std::vector<std::string> &columns, const Value &row, Format format,
                std::string &out);

// Shows how much of a long operation is done while this exists, if the messages
// go to a terminal.
class StatusLine
{
  public:
    explicit StatusLine(const Progress &progress);
    ~StatusLine();
    StatusLine(const StatusLine &) = delete;
    StatusLine &operator=(const StatusLine &) = delete;

  private:
    void run();

    const Progress &progress_;
    std::mutex mutex_;
    std::condition_variable ended_;
    bool has_ended_ = false;
    std::thread thread_;
};
} // namespace chernobog::trace::cli
