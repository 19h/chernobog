#pragma once
#include "terms.hpp"
#include <utility>

// The value of a term for given inputs.
namespace chernobog::symbolic
{
// Gives nothing for what nobody knows.
class PartialEnvironment
{
  public:
    virtual ~PartialEnvironment() = default;
    virtual MaybeNumber find_input(const std::string &name, uint32_t bits) = 0;
    // One byte of the memory with this name, before any store.
    virtual std::optional<uint8_t> find_byte(const std::string &memory, uint64_t address) = 0;
    // Equal operands need equal results.
    virtual MaybeNumber find_named(const std::string &name, uint32_t bits,
                                   const std::vector<Number> &of) = 0;
    // Where an address of the database is while the program runs.
    virtual uint64_t locate(uint64_t address) = 0;
};

// Knows everything.
class Environment : public PartialEnvironment
{
  public:
    virtual Number input(const std::string &name, uint32_t bits) = 0;
    virtual uint8_t byte(const std::string &memory, uint64_t address) = 0;
    virtual Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) = 0;

    MaybeNumber find_input(const std::string &name, uint32_t bits) final
    {
        return input(name, bits);
    }
    std::optional<uint8_t> find_byte(const std::string &memory, uint64_t address) final
    {
        return byte(memory, address);
    }
    MaybeNumber find_named(const std::string &name, uint32_t bits,
                           const std::vector<Number> &of) final
    {
        return named(name, bits, of);
    }
};

// Terms without bits have no value. The values stay until something that they depend on changes.
class Evaluation
{
  public:
    Evaluation(const Terms &terms, PartialEnvironment &environment)
        : terms_(terms), environment_(environment)
    {
    }
    Evaluation(const Evaluation &) = delete;
    Evaluation &operator=(const Evaluation &) = delete;

    // Nothing when the value depends on something that nobody knows.
    MaybeNumber find(Term term);
    // For an environment that knows everything.
    Number value_of(Term term) { return find(term).value(); }

    // Why nothing is known about a term: an input, an operation that only has a name, or a load
    // from memory with unknown contents.
    Term find_cause(Term term);

    // Somebody has found out what a term is that was not known. It stays like this until
    // `change`, also when its operands change.
    void give(Term term, const Number &value);
    // Those since the last time.
    std::vector<std::pair<Term, Number>> take_given() { return std::exchange(given_, {}); }

    // The environment has something else for an input or a memory, or `give` does not hold
    // anymore.
    void change(Term term);
    // The environment can know more than before.
    void forget_unknown();

    // From now on, `take_changed` has the term when its value can be another one than the last
    // time that somebody asked for it. The first time, it is there in any case.
    void watch(Term term);
    std::vector<Term> take_changed() { return std::exchange(changed_, {}); }

  private:
    struct Byte
    {
        std::optional<uint8_t> value;
        // Otherwise the term that is not known, or nothing when it is the memory itself. That is
        // the other one then.
        Term cause = nullptr, memory = nullptr;
    };
    static constexpr uint32_t none = ~uint32_t(0);
    // When one is current, all operands are, unless it was given. When one is not, those that
    // it is an operand of are not either, unless its value made no difference to them.
    struct Entry
    {
        Term term = nullptr;
        MaybeNumber value;
        bool is_current = false, is_given = false, is_watched = false;
        // Whether the operands know that it uses them.
        bool is_linked = false;
        // In `missing_`, where it stays until the next `forget_unknown`.
        uint32_t missing = none;
        // In `uses_`.
        uint32_t first_use = none;
    };
    struct Use
    {
        Entry *user = nullptr;
        uint32_t next = none;
    };
    // A term without a value because the environment did not know something. All others without
    // one depend on such terms.
    struct Missing
    {
        Entry *entry = nullptr;
        // For a load, the first byte that was not known.
        Term memory = nullptr;
        uint64_t address = 0;
    };

    Entry &entry_of(Term term);
    const MaybeNumber &current(Term term) const { return values_.at(term).value; }
    MaybeNumber calculate(Term term);
    Byte load(Term memory, uint64_t address);
    void link(Entry &entry);
    void forget(Entry &entry);

    const Terms &terms_;
    PartialEnvironment &environment_;
    // Entries stay where they are.
    std::unordered_map<Term, Entry> values_;
    std::vector<Use> uses_;
    std::vector<Missing> missing_;
    // What `calculate` has not got from the environment.
    std::optional<Missing> refused_;
    std::vector<std::pair<Term, Number>> given_;
    std::vector<Term> changed_;
};
} // namespace chernobog::symbolic
