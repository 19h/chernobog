#pragma once
#include "code_source.hpp"
#include "query.hpp"

namespace chernobog::trace
{
// An instruction that ran at an address. Programs that change or unpack their code have
// several of them there, or some that no file has.
struct CodeVersion
{
    // Has the address, the mode and the bytes. It belongs to the store.
    const rxt::Form *form = nullptr;
    uint64_t executions = 0;
    // Its first and its last event, and its memory at the first one.
    uint64_t first = 0, last = 0;
    CodePlace place;
    // How many different instructions the same memory had at this address, which is the
    // largest number when several processes have the instruction. Another program at the
    // same address of another process is not another version.
    uint32_t versions = 1;
    // What had put it there before the first event. It is `none` when the recording does
    // not have the memory writes.
    CodeSource source;

    // Whether the recording shows that it was not there from the start.
    bool is_made() const
    {
        const CodeSource::Kind kind = source.kind;
        return versions > 1 ||
               (kind != CodeSource::Kind::none && kind != CodeSource::Kind::no_page);
    }
};

// All instructions that a filter selects, in the order of their addresses and first
// events. Throws UnavailableError when the recording does not have their bytes, and
// Cancelled.
std::vector<CodeVersion> find_versions(const Store &store, const Filter &filter,
                                       Progress *progress = nullptr);
} // namespace chernobog::trace
