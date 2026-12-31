#pragma once
#include "model.hpp"
#include "symbolic/terms/evaluate.hpp"

// Follows a model with numbers.
namespace chernobog::symbolic
{
// Memory at some time. Later ones share what they do not change.
class Snapshot
{
  public:
    using Pointer = std::shared_ptr<const Snapshot>;

    // Without changes, or with all of them when there are many before.
    explicit Snapshot(Pointer before);
    virtual ~Snapshot() = default;

    virtual uint8_t read(uint64_t address) const;
    void write(uint64_t address, uint8_t value) { bytes_[address] = value; }
    const std::unordered_map<uint64_t, uint8_t> &changes() const { return bytes_; }
    const Pointer &before() const { return before_; }

  private:
    static constexpr uint32_t most_layers = 12;

    Pointer before_;
    uint32_t layers_ = 0;
    std::unordered_map<uint64_t, uint8_t> bytes_;
};

// What the model cannot know.
class Outside
{
  public:
    virtual ~Outside() = default;
    virtual Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) = 0;
    virtual uint64_t locate(uint64_t address) = 0;
    // A value for `undefined` and `outside`, which the block has at a step. Terms can also have
    // values of blocks that were not executed, where these make no difference, as in "or". Any
    // number will do.
    virtual Number invent(uint32_t block, const std::string &name, uint32_t bits) = 0;
    // Gives numbers to the results of a call, and returns memory after it.
    virtual Snapshot::Pointer call(uint32_t block, const Effect &effect, uint64_t target,
                                   const std::vector<Number> &arguments,
                                   const Snapshot::Pointer &memory,
                                   std::vector<Number> &results) = 0;
    // A node was executed, and its terms have values. `refuted` is the first assumption that did
    // not hold, here or before.
    virtual void visit(uint32_t, const ModelNode &, Evaluation &, const Assumption * /* refuted */)
    {
    }
};

class ModelMachine : private Environment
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
            // No edge has a condition that holds: the model is wrong.
            lost
        };
        Kind kind = Kind::lost;
        uint32_t node = 0;
        uint64_t target = 0;
        // The first assumption that did not hold.
        const Assumption *refuted = nullptr;
    };

    // `memory` is that at the start. The registers are inputs of the model.
    ModelMachine(const Model &model, Outside &outside, Snapshot::Pointer memory);

    void set_input(const std::string &name, const Number &value);
    // Assumptions are checked in every node.
    Outcome run(size_t most_nodes);
    // At the end.
    Number read(Place place);
    uint8_t read_memory(uint64_t address);

  private:
    Number input(const std::string &name, uint32_t bits) override;
    uint8_t byte(const std::string &memory, uint64_t address) override;
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override;
    uint64_t locate(uint64_t address) override { return outside_.locate(address); }

    // Memory with the stores of a term.
    Snapshot::Pointer store(Term memory);
    const Assumption *find_refuted();

    const Model &model_;
    Outside &outside_;
    uint32_t node_ = 0;
    std::map<std::pair<std::string, uint32_t>, Number> inputs_;
    std::unordered_map<std::string, Snapshot::Pointer> memories_;
    std::unique_ptr<Evaluation> evaluation_;
    // At the end.
    Snapshot::Pointer last_;
    // For each node, the values that it needs from outside.
    std::unordered_map<uint32_t, std::vector<Term>> invented_;
    // For the start of each loop, what gets its value in the loop.
    std::unordered_map<uint32_t, std::vector<Term>> inside_;
    // The terms in the conditions of all assumptions, the operands of each one first.
    std::vector<Term> terms_of_conditions_;
};
} // namespace chernobog::symbolic
