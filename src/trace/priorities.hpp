#pragma once
#include "claims.hpp"
#include "session.hpp"
#include <map>

// Which places of a function an analysis looks at first, when recordings have a say in that.
// They only decide about the order. What an analysis accepts, what it needs for that and how
// long it may take is not known here, and it is not told what a recording has.
namespace chernobog::trace
{
enum class PriorityMode : uint8_t
{
    // The usual order.
    off,
    // Places that a recording has executed come first.
    observed,
    // Places come first where a recording is not what a claim says.
    disagreements
};
const char *name_of(PriorityMode mode);
std::optional<PriorityMode> find_priority_mode(const std::string &name);

struct PrioritySettings
{
    PriorityMode mode = PriorityMode::off;
    // Whether the order only depends on the database and the recordings: neither on the time
    // that something takes, nor on what was decompiled before.
    bool is_deterministic = false;
};

// Those with a smaller number come first.
enum class PriorityReason : uint8_t
{
    // An observation refutes a claim about this instruction, or one that it relies on.
    disputed,
    // This is so for another instruction in the same block.
    near_dispute,
    // It was executed.
    observed,
    // Nothing of this kind.
    usual
};
const char *name_of(PriorityReason reason);

struct PriorityCause
{
    PriorityReason reason = PriorityReason::usual;
    // The number of the recording, and its first event of this kind. Zero for the usual reason.
    uint32_t recording = 0;
    uint64_t event = 0;
    // The instruction that was executed or that the claim matters for, and what the claim says.
    uint64_t address = 0;
    std::string claim;
};

// A recording that has a say.
struct NumberedRecording
{
    uint32_t number = 0;
    std::shared_ptr<const LoadedRecording> recording;
};

// What the recordings tell about a function.
struct PriorityEvidence
{
    struct Code
    {
        PriorityCause cause;
        // It belongs to the recording.
        const rxt::Form *form = nullptr;
    };
    std::vector<NumberedRecording> recordings;
    std::vector<Code> executed;
    std::vector<PriorityCause> disputes;
};
// Looks for what the mode needs. All mappings must be usable. `ranges` are the parts of the
// function, and `texts` tell what each claim says. Throws FormatError and Cancelled.
PriorityEvidence find_evidence(PriorityMode mode, std::vector<NumberedRecording> recordings,
                               const std::vector<AddressRange> &ranges,
                               const std::vector<Claim> &claims,
                               const std::vector<std::string> &texts, Progress *progress = nullptr);
// Whether a claim can be checked without reading a whole recording. Others are not worth the
// time before a function is analyzed.
bool is_quick(const Claim &claim);

class SiteOrder
{
  public:
    // The usual order.
    SiteOrder() = default;
    // Code that is not what the database shows has no say.
    SiteOrder(const PriorityEvidence &evidence, CodeComparer &comparer);

    // Why an instruction of this block comes first, or the usual reason.
    PriorityCause find(uint64_t address, const AddressRange &block) const;
    bool is_usual() const { return places_.empty(); }

  private:
    std::map<uint64_t, PriorityCause> places_;
};

// How it ended when an analysis looked at a place.
enum class CheckResult : uint8_t
{
    // It has proven a simpler form.
    proved,
    // It is done, and found none.
    unchanged,
    // It did not get an answer: a query was too difficult, or the time was over.
    unresolved
};
const char *name_of(CheckResult result);

// A place that an analysis has looked at.
struct SiteCheck
{
    uint64_t address = 0;
    PriorityCause cause;
    // The analysis looks at a function again after each change.
    uint64_t times = 0;
    // The best one.
    CheckResult result = CheckResult::unresolved;
    uint64_t elapsed_ns = 0;
};

// The order for one function, and what became of it.
class Schedule
{
  public:
    // More places than these are not written down.
    static constexpr size_t most_checks = 4096;

    // `omitted` tells which recordings had no say, and why, for people.
    Schedule(PrioritySettings settings, SiteOrder order, std::vector<std::string> omitted)
        : settings_(settings), order_(std::move(order)), omitted_(std::move(omitted))
    {
    }

    // Smaller numbers come first. The analysis has an order of its own for equal ones.
    unsigned rank(uint64_t address, const AddressRange &block) const
    {
        return unsigned(order_.find(address, block).reason);
    }
    void add(uint64_t address, const AddressRange &block, CheckResult result, uint64_t elapsed_ns);

    const PrioritySettings &settings() const { return settings_; }
    const std::vector<std::string> &omitted() const { return omitted_; }
    // In the order in which the analysis first looked at them.
    const std::vector<SiteCheck> &checks() const { return checks_; }
    // Whether these are all.
    bool is_complete() const { return is_complete_; }

  private:
    PrioritySettings settings_;
    SiteOrder order_;
    std::vector<std::string> omitted_;
    std::vector<SiteCheck> checks_;
    // Positions in `checks_`.
    std::map<uint64_t, size_t> positions_;
    bool is_complete_ = true;
};

// The settings of a database, and what has happened with them.
class Priorities
{
  public:
    virtual ~Priorities() = default;
    virtual PrioritySettings settings() const = 0;
    virtual void choose(const PrioritySettings &settings) = 0;

    // The last look at a function is forgotten. Null for the usual order.
    void begin(uint64_t function, std::shared_ptr<Schedule> schedule);
    void forget() { schedules_.clear(); }
    // By the first address of the function.
    const std::map<uint64_t, std::shared_ptr<Schedule>> &schedules() const { return schedules_; }

  private:
    std::map<uint64_t, std::shared_ptr<Schedule>> schedules_;
};
} // namespace chernobog::trace
