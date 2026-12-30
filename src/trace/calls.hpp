#pragma once
#include "query.hpp"
#include <string>

namespace chernobog::trace
{
// Where a context went on after an instruction.
struct Continuation
{
    uint64_t address = 0;
    // The next instruction of the context. When the context was interrupted
    // before it could run, this is missing.
    std::optional<uint64_t> event;
};
// Nothing when the recording does not tell, for example because execution was
// left out or because it ends there.
std::optional<Continuation> find_continuation(const Store &store, const Execution &execution);

// Whether an instruction can go on elsewhere than behind itself. Those that
// call the system are not included.
bool is_transfer(rxt::Flow flow);
// Whether the instruction had all its effects.
bool is_completed(const Execution &execution);

// How a context came to an instruction.
enum class Arrival : uint8_t
{
    // Because something returned to it.
    returned,
    other,
    // What the context did before it is not recorded.
    unseen,
    unclear
};
Arrival find_arrival(const Store &store, const Execution &execution);
// The same when an instruction with this flow was completed directly before it.
Arrival arrival_after(rxt::Flow flow);

// The other end of a call.
struct CallEnd
{
    // Missing when it was not found. `reason` then tells why.
    std::optional<uint64_t> event;
    // False when the CPU of a machine can have run other threads of its system
    // in between, which a recording does not show.
    bool is_certain = false;
    // For people. Empty when it is certain.
    std::string reason;
};
// The instruction with which a context went on after a call had returned, and
// the call from which a return came. They follow from the addresses of the call
// and of the instruction behind it: every other call of the same place in
// between must have returned, too. When a program leaves a call in another way,
// for example with `longjmp`, its end is not found. If the function was
// recursive, the end of an outer call of the same place can then take its place,
// because the addresses alone do not tell them apart.
//
// The event must exist. They throw std::invalid_argument when it is no call or
// no return that was completed, UnavailableError and Cancelled.
CallEnd find_return(const Store &store, uint64_t call, Progress *progress = nullptr);
CallEnd find_call(const Store &store, uint64_t event, Progress *progress = nullptr);
} // namespace chernobog::trace
