#pragma once

#include "../common/x86_stream.h"
#include <string>

class insn_t;
class mba_t;

namespace chernobog::ida_analysis
{
struct StreamInspection
{
    static constexpr size_t byte_limit = 16384, node_limit = 4096, edge_limit = 8192;
    bool available = false, truncated = false;
    uint64_t root = 0;
    std::string reason;
    using Rows = std::vector<std::map<std::string, std::string>>;
    Rows nodes, edges, records, conflicts, repairs;
};

// Neither the byte inventory nor its conditional facts publish native edges.
StreamInspection inspect_x86_stream(uint64_t root);
void step_x86_context(x86_stream::Context &state, const insn_t &instruction);
int simplify_stream_conditions(mba_t *mba);
} // namespace chernobog::ida_analysis
