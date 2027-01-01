#pragma once
#include "model.hpp"
#include "symbolic/terms/evaluate.hpp"

// Follows a model with numbers. What nobody knows stays unknown.
namespace chernobog::symbolic
{
// Memory at some time. Later ones share what they do not change.
class Snapshot
{
  public:
    using Pointer = std::shared_ptr<const Snapshot>;
    using Byte = std::optional<uint8_t>;

    // Without changes, or with all of them when there are many before.
    explicit Snapshot(Pointer before);
    virtual ~Snapshot() = default;

    virtual Byte read(uint64_t address) const;
    void write(uint64_t address, Byte value) { bytes_[address] = value; }
    // Nobody knows where something was written.
    void forget()
    {
        bytes_.clear();
        is_forgotten_ = true;
    }
    const std::unordered_map<uint64_t, Byte> &changes() const { return bytes_; }
    const Pointer &before() const { return before_; }

  private:
    static constexpr uint32_t most_layers = 12;

    Pointer before_;
    uint32_t layers_ = 0;
    std::unordered_map<uint64_t, Byte> bytes_;
    // Whether the other bytes are unknown, and not those of the one before.
    bool is_forgotten_ = false;
};

// What the model cannot know.
class Outside
{
  public:
    virtual ~Outside() = default;
    virtual MaybeNumber named(const std::string &name, uint32_t bits,
                              const std::vector<Number> &of) = 0;
    virtual uint64_t locate(uint64_t address) = 0;
    // A value for `undefined` and `outside`, which the block has at a step. Terms can also have
    // values of blocks that were not executed, where these make no difference, as in "or". Any
    // number will do, or none.
    virtual MaybeNumber invent(uint32_t block, const std::string &name, uint32_t bits) = 0;
    // Gives numbers to the results of a call, and returns memory after it. The target and the
    // arguments have values.
    virtual Snapshot::Pointer call(uint32_t block, const Effect &effect, Evaluation &evaluation,
                                   const Snapshot::Pointer &memory,
                                   std::vector<MaybeNumber> &results) = 0;
    // A node was executed, and its terms have values. What it gives to terms stays until the
    // next round of a loop. `refuted` is the first assumption that did not hold, here or before.
    virtual void visit(uint32_t, const ModelNode &, Evaluation &, const Assumption * /* refuted */)
    {
    }
    // No condition is known to hold, and some are not known at all. Returns `ModelEdge::way` of
    // the edge that execution takes, `leaves`, or nothing when that is not known either.
    static constexpr uint32_t leaves = ~uint32_t(0);
    virtual std::optional<uint32_t> choose(uint32_t /* block */, const ModelNode &, Evaluation &)
    {
        return std::nullopt;
    }
    // Execution takes an edge. The variables of its target get their values next.
    virtual void enter(const ModelEdge &, const ModelNode & /* target */, Evaluation &) {}
};

class ModelMachine : private PartialEnvironment
{
  public:
    struct Outcome
    {
        enum class Kind : uint8_t
        {
            // To the caller, to another function, or nowhere.
            returns,
            jumps,
            stops,
            // After too many nodes.
            goes_on,
            // A condition depends on something that nobody knows.
            unknown,
            // No edge has a condition that holds: the model is wrong.
            lost
        };
        Kind kind = Kind::lost;
        uint32_t node = 0;
        MaybeNumber target;
        // The first assumption that did not hold.
        const Assumption *refuted = nullptr;
    };

    // `memory` is that at the start. The registers are inputs of the model.
    ModelMachine(const Model &model, Outside &outside, Snapshot::Pointer memory);

    void set_input(const std::string &name, uint32_t bits, const MaybeNumber &value);
    // Assumptions are checked in every node.
    Outcome run(size_t most_nodes);
    // At the end.
    MaybeNumber read(Place place);
    Snapshot::Byte read_memory(uint64_t address);

  private:
    MaybeNumber find_input(const std::string &name, uint32_t bits) override;
    Snapshot::Byte find_byte(const std::string &memory, uint64_t address) override;
    MaybeNumber find_named(const std::string &name, uint32_t bits,
                           const std::vector<Number> &of) override
    {
        return outside_.named(name, bits, of);
    }
    uint64_t locate(uint64_t address) override { return outside_.locate(address); }

    // Evaluates terms anew, because inputs have changed.
    void begin();
    // What somebody has found out.
    void remember();
    bool holds(Term condition);
    // Memory with the stores of a term.
    Snapshot::Pointer store(Term memory);
    const Assumption *find_refuted();

    const Model &model_;
    Outside &outside_;
    uint32_t node_ = 0;
    std::map<std::pair<std::string, uint32_t>, MaybeNumber> inputs_;
    std::unordered_map<std::string, Snapshot::Pointer> memories_;
    std::unique_ptr<Evaluation> evaluation_;
    std::unordered_map<Term, Number> learned_;
    // At the end.
    Snapshot::Pointer last_;
    // For each node, the values that it needs from outside.
    std::unordered_map<uint32_t, std::vector<Term>> invented_;
    // For the start of each loop, what gets its value in the loop.
    std::unordered_map<uint32_t, std::vector<Term>> inside_;
    // The terms in the conditions of assumptions that have to hold in a node, or everywhere. The
    // operands of each one come first.
    std::map<uint32_t, std::vector<Term>> terms_of_conditions_;
};
} // namespace chernobog::symbolic
