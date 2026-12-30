#pragma once
#include "../requests.hpp"

// The recordings of the databases that are open in this process.
namespace chernobog::trace::ida
{
// Answers a question about the current database. The first one loads what was
// attached to it before. Work that takes long happens in another thread, while
// IDA shows a box in which it can be cancelled.
std::string ask(const Question &question);

// Forgets a database, which is named by its number in IDA, and stops what goes
// on for it.
void close(int64_t database);
} // namespace chernobog::trace::ida
