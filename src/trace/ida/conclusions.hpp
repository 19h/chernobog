#pragma once
#include "decompiler.hpp"
#include "../ledger.hpp"
#include <vector>

namespace chernobog::ida_analysis
{
class NativeAnalysisEngine;
}

// Where the analyses of this plugin write down what they conclude about the current database,
// so that recordings can be compared with it. None of them reads it, so that an analysis does
// the same whether somebody has a recording or not. Nothing here throws. What cannot be said
// about the instructions of the program in general is left out.
namespace chernobog::trace::ida::conclusions
{
// The microcode of a function is made again.
void begin(ea_t function);
// Its microcode got copies of code for special cases.
void specialize(ea_t function);

// Conditional jumps in the microcode that always go on at one of their two targets.
struct Decision
{
    // Numbers of blocks. The first one ends with the jump.
    int block = 0, target = 0;
};
// Must be told before the microcode is changed.
void add_decisions(const mba_t &mba, const std::vector<Decision> &decisions, const char *source);
// Where an indirect jump, a return or a call goes.
void add_targets(const mba_t &mba, ea_t site, const std::vector<ea_t> &targets, const char *source);
// Memory that always has the same contents, which the instruction `use` relies on.
void add_memory(const mba_t &mba, ea_t use, ea_t address, uint64_t value, int size,
                const char *source);
// An instruction in the microcode was replaced by one that calculates the same.
void add_expression(const mblock_t &block, const minsn_t &changed, const char *source);
// A text in UTF-8 that a function makes or uses. Lasting when the analysis does not look for it
// again.
void add_text(ea_t function, ea_t address, const char *text, Claim::Basis basis, const char *source,
              bool is_lasting = false);

// Where instructions go on, before their code is patched. Added when nothing is patched any
// more, because that would make other claims doubtful.
struct Flow
{
    ea_t function = BADADDR;
    Claim claim;
};
void read_flow(std::vector<Flow> &flows, ea_t function, ea_t site, const std::vector<ea_t> &targets,
               const char *source);
void add_flows(std::vector<Flow> flows);

// Changes of the database while this exists come from the analyses themselves. Others make
// everything doubtful that they have concluded.
class OwnChanges
{
  public:
    OwnChanges();
    ~OwnChanges();
    OwnChanges(const OwnChanges &) = delete;
    OwnChanges &operator=(const OwnChanges &) = delete;
};
// Called for the events of IDA about the current database.
void on_database_event(int event, va_list arguments);
// After the database went back to an earlier state.
void forget_all();

// The engine keeps its conclusions itself. It must exist until the database is removed here.
void add_database(int64_t database, const ida_analysis::NativeAnalysisEngine &engine);
void remove_database(int64_t database);

// Everything that was written down about the current database, and what IDA's own analysis says
// about its code: of the functions with these addresses, or of all when there are none. Without
// the decompiler, the result does not depend on what was decompiled before.
ClaimCollection find(const std::vector<uint64_t> &functions, bool with_decompiler = true);
// Whether the microcode of the function was made since something changed there.
bool has(ea_t function);
} // namespace chernobog::trace::ida::conclusions
