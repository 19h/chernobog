#pragma once
#include "rxt/replay.hpp"
#include "store.hpp"

namespace chernobog::trace
{
// The contents of a register, with one value for each of its cells, least
// significant first. Cells that the recording does not know are missing.
using Cells = std::vector<std::optional<uint64_t>>;

// A register that an instruction has changed, with its contents afterwards.
struct RegisterChange
{
    // Position in `rxt::Architecture::registers`.
    size_t number = 0;
    Cells cells;
};

struct MemoryAccess
{
    bool write = false;
    uint64_t address = 0;
    uint64_t size = 0;
    // In the order of their addresses. Missing when they were not observed.
    std::optional<std::vector<uint8_t>> bytes;
};

// What an instruction did, as far as the recording tells. Whether everything
// is included follows from `rxt::Config::capabilities`.
struct Effects
{
    std::vector<RegisterChange> registers;
    std::vector<MemoryAccess> accesses;
};

// Restores effects. Reading events in ascending order is fast, because a chunk
// can only be restored from its start.
class EffectReader
{
  public:
    // The store must outlive the reader.
    explicit EffectReader(const Store &store);
    // An event that exists.
    Effects read(uint64_t event);

  private:
    const Store &store_;
    // The register of each cell.
    std::vector<size_t> registers_;
    size_t segment_ = 0;
    std::shared_ptr<const Section> section_;
    std::optional<rxt::Replay> replay_;
};
} // namespace chernobog::trace
