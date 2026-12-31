#pragma once
#include "../priorities.hpp"
#include "../requests.hpp"
#include <chrono>

// The recordings of the databases that are open in this process.
namespace chernobog::trace::ida
{
// Does something in another thread, while IDA shows a box in which it can be cancelled when it
// takes long. The work is also cancelled after `most`. Throws what the work throws.
void run_beside(const std::function<void(Progress *)> &work,
                const std::optional<std::chrono::milliseconds> &most = std::nullopt);

// The recordings of the current database that can be used with it. Those that are still being
// loaded are only there when somebody waits for them. `omitted` gets the reason for each one
// that is missing. Can also be called while a question is answered.
std::vector<NumberedRecording> find_recordings(bool waits, std::vector<std::string> &omitted);

// Answers a question about the current database. The first one loads what was
// attached to it before. Work that takes long happens in another thread, while
// IDA shows a box in which it can be cancelled.
std::string ask(const Question &question);

// Forgets a database, which is named by its number in IDA, and stops what goes
// on for it.
void close(int64_t database);
} // namespace chernobog::trace::ida
