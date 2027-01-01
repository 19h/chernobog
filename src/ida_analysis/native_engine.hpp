/* Per-database native IDA analysis-quality engine. */
#pragma once

#include <cstddef>
#include <cstdarg>
#include <memory>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace chernobog::ida_analysis
{

struct X86RegionInspection;
struct StreamInspection;

// Read-only projection of live conclusions, never persisted ownership receipts.
struct NativeInspection
{
    static constexpr size_t proof_limit = 128, dependency_limit = 64;
    bool available = false;
    int64_t database = -1;
    uint64_t function = 0;
    size_t omitted = 0;
    std::vector<std::map<std::string, std::string>> records;
};

// Bounded, read-only condition-site inventory. Rows are recomputed observations,
// not native proofs or authorization to lower the corresponding instruction.
struct NativeConditionInspection
{
    static constexpr size_t head_limit = 4096, site_limit = 64, support_limit = 64;
    bool available = false, truncated = false;
    int64_t database = -1;
    uint64_t function = 0;
    size_t heads_examined = 0, condition_sites = 0, omitted = 0;
    std::vector<std::map<std::string, std::string>> records;
};

// What a current proof says about every execution of an instruction. Proofs that only hold in
// the context of one call have none.
struct NativeConclusion
{
    uint64_t site = 0;
    // Where execution goes on after it, or the byte that it writes.
    std::optional<uint64_t> target, written;
    std::string text;
};

struct NativeAnalysisStats
{
    size_t redundant_prefixes = 0;
    size_t get_pc_gadgets = 0;
    size_t push_return_targets = 0;
    size_t zero_register_branches = 0;
    size_t opposite_branch_pairs = 0;
    size_t entry_predicates = 0;
    size_t known_flag_branches = 0;
    size_t indirect_targets = 0;
    size_t gaps_retyped = 0;
    size_t get_pc_tail_extensions = 0;
    size_t orphan_functions = 0;
    size_t extended_functions = 0;
    size_t outlined_wrappers = 0;
    size_t post_scan_heads = 0;
    size_t post_scan_functions = 0;
    size_t direct_jump_decode_attempts = 0;
    size_t direct_jump_targets_decoded = 0;
    size_t direct_jump_heads_reanalyzed = 0;
    size_t function_updates_scoped = 0;
    size_t function_updates_global = 0;
    size_t proof_revalidation_calls = 0;
    size_t proof_revalidation_checks = 0;
    size_t proof_revalidation_skipped = 0;
    size_t proof_metadata_reuses = 0;
    size_t item_topology_invalidations = 0;
    bool direct_jump_decode_truncated = false;
    bool post_scan_truncated = false;
};

class NativeAnalysisEngine
{
  public:
    NativeAnalysisEngine();
    ~NativeAnalysisEngine();

    NativeAnalysisEngine(const NativeAnalysisEngine &) = delete;
    NativeAnalysisEngine &operator=(const NativeAnalysisEngine &) = delete;

    bool enabled() const;
    void reset();
    // The queues of auto-analysis are empty, and can get more work now.
    void on_empty_queues();
    void on_autoanalysis_complete();
    void on_database_event(int event, va_list arguments);
    const NativeAnalysisStats &stats() const;
    NativeInspection inspect(uint64_t function_start) const;
    // Of one function, or of the whole database. Read-only, like the inspection.
    std::vector<NativeConclusion> conclusions(std::optional<uint64_t> function_start) const;
    NativeConditionInspection inspect_conditions(uint64_t function_start) const;
    StreamInspection inspect_stream(uint64_t root) const;
    X86RegionInspection inspect_region(uint64_t root, bool candidate_decode = false) const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace chernobog::ida_analysis
