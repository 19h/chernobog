#pragma once
#include "chunk.hpp"
#include "shadow.hpp"
#include <unordered_map>

namespace chernobog::trace::rxt
{
// Restores registers and memory accesses of a chunk, one instruction after the
// other. The chunk must outlive the replay.
class Replay
{
  public:
    struct Step
    {
        uint32_t position = 0;
        // Position in `Chunk::forms`.
        uint32_t local_form = 0;
        // The values of the form; see `Form::slots`. They are valid until the
        // next call.
        const uint64_t *values = nullptr;
        size_t count = 0;
    };

    // `forms` are all forms of the lane that precede the chunk.
    Replay(const Chunk &chunk, const std::vector<Form> &forms, const Architecture &architecture);
    Replay(const Replay &) = delete;
    Replay &operator=(const Replay &) = delete;

    // Position of the next instruction.
    uint32_t position() const { return uint32_t(position_); }
    // Applies the events before the next instruction, so that the registers
    // and the memory are those that it finds.
    void prepare()
    {
        if (event_position_ == position_)
            apply_events(false);
    }
    // Restores the next instruction and applies its effects. Returns false
    // after the last one.
    bool step(Step &step);
    // Restores everything before the instruction at `position`.
    void run_to(uint32_t position);

    // What the next instruction finds; see `prepare`.
    uint64_t context() const { return context_; }
    uint64_t window() const { return window_; }
    std::optional<uint64_t> cell(size_t index) const
    {
        return known_[index] ? std::optional<uint64_t>(operands_[index]) : std::nullopt;
    }
    // The byte at an address, when the chunk has shown it.
    std::optional<uint8_t> memory(uint64_t address) { return shadow_.byte(address); }
    const Shadow &shadow() const { return shadow_; }

    // Checks after the last instruction that nothing is left over.
    void finish();

  private:
    static constexpr uint32_t never = 0xffffffff;

    // Rules that need no look at all their fields.
    enum class Speed : uint8_t
    {
        stored,
        memory,
        // Always the constant.
        constant,
        // `x + constant`
        offset,
        // `x + (y << amount) + constant`
        sum,
        general
    };
    enum class Part : uint8_t
    {
        address,
        read,
        write,
        cell
    };
    // How one value is restored.
    struct Plan
    {
        Rule rule;
        // Bits of the value that exist, or that a 32-bit sum has.
        uint64_t mask = ~uint64_t(0);
        // Next execution in which the rule fails.
        uint32_t miss = never;
        uint16_t cell = 0;
        uint8_t unit = 0, size = 8;
        Speed speed = Speed::general;
        Part part = Part::address;
    };
    // What the chunk stores for one value, as positions in the lists below.
    struct Feed
    {
        // The failure after the next one.
        uint32_t miss_at = 0, miss_end = 0;
        uint32_t value_at = 0, value_end = 0;
    };
    struct FormPlan
    {
        uint32_t first = 0, end = 0;
        // Number of values that belong to accesses.
        uint32_t data = 0;
        uint32_t executions = 0;
    };

    static Speed speed_of(const Rule &rule);
    void plan_forms(const std::vector<Form> &forms, const Architecture &architecture);
    void read_values(const std::vector<uint8_t> &classes);
    void apply_events(bool transfers);
    void switch_to(uint64_t context);
    void next_event();
    uint64_t stored(size_t index, bool failed);

    const Chunk &chunk_;
    std::vector<uint32_t> path_;
    size_t position_ = 0;
    // The next event and the instruction that follows it.
    size_t event_ = 0, event_position_ = 0;
    size_t cells_ = 0;
    std::optional<uint16_t> flags_;
    FlagLayout layout_ = FlagLayout::none;
    uint64_t context_ = 0;
    uint64_t window_ = 0;
    // The cells of the active context, followed by the values of the current
    // instruction, and which cells are known.
    std::vector<uint64_t> operands_;
    std::vector<uint8_t> known_;
    std::unordered_map<uint64_t, Registers> waiting_;
    std::vector<Plan> plans_;
    // One for each plan.
    std::vector<Feed> feeds_;
    std::vector<FormPlan> forms_;
    std::vector<uint32_t> misses_;
    std::vector<uint64_t> values_;
    Shadow shadow_;
};
} // namespace chernobog::trace::rxt
