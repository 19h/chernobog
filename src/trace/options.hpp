#pragma once
#include "mapping.hpp"
#include "value.hpp"
#include <set>

// What people and scripts write.
namespace chernobog::trace
{
// A decimal number, or a hexadecimal one after "0x". Nothing for other text.
std::optional<uint64_t> parse_number(const std::string &text);
// One address, or "A:B" for the addresses from A up to B without B. Nothing for
// other text and for an empty range.
std::optional<AddressRange> parse_addresses(const std::string &text);
// "A:B" for the events from A up to B without B. Without A it starts at the
// first event, and without B nothing ends it.
std::optional<std::pair<uint64_t, uint64_t>> parse_events(const std::string &text);

// The members of a JSON object, each of which can be missing or null. The
// functions throw std::invalid_argument for a member of another kind.
class Options
{
  public:
    // Empty text stands for no options.
    explicit Options(const std::string &json);
    explicit Options(Value object);

    bool has(const std::string &name) const;
    // Whether all members are missing.
    bool is_empty() const;
    // False when it is missing.
    bool flag(const std::string &name);
    // Large numbers can also be text, as in the results.
    std::optional<uint64_t> number(const std::string &name);
    std::optional<std::string> text(const std::string &name);
    // A list, or only one item. Empty when it is missing.
    std::vector<uint64_t> numbers(const std::string &name);
    std::vector<uint32_t> positions(const std::string &name);
    std::vector<std::string> texts(const std::string &name);
    // Of any kind.
    std::vector<Value> items(const std::string &name);
    std::vector<AddressRange> addresses(const std::string &name);
    // As for `parse_events`.
    std::optional<std::pair<uint64_t, uint64_t>> events(const std::string &name);
    // An object with options of its own, or a list of objects.
    std::optional<Options> object(const std::string &name);
    std::vector<Options> objects(const std::string &name);

    // Refuses members that nobody has asked for. They are mistakes, and to
    // ignore them would give a result that looks like an answer.
    void finish() const;

  private:
    const Value *find(const std::string &name);
    template <typename Take> void for_each_item(const std::string &name, Take take);

    Value object_;
    std::set<std::string> known_;
};

// Throw UnavailableError when the recording does not tell which modules were
// loaded, or which address spaces were used. This is not the same as none.
void check_modules(const Store &store, Progress *progress = nullptr);
void check_spaces(const Store &store, Progress *progress = nullptr);
// Throws std::invalid_argument when the recording does not have a lane, module
// or address space of the filter, or UnavailableError as above.
void check_filter(const Store &store, const Filter &filter, Progress *progress = nullptr);
// The same for an event.
void check_event(const Store &store, uint64_t event);

// Parts of a filter that have names in the recording.
struct FilterNames
{
    // Registers of which the instruction must change one.
    std::vector<std::string> registers;
    // What the instruction must be, or what must have happened to it or next to
    // it. One of them is enough.
    std::vector<std::string> types;
    // Numbers of processes of which one must have run the instruction.
    std::vector<uint64_t> processes;
};
// The possible types: "call", "jump", "indirect-call", "indirect-jump",
// "conditional-jump", "return" and "system" for instructions, where the first
// two include the indirect ones, and the name of each `Kind`.
std::vector<std::string> event_types();
// Checks the filter and adds the names. Throws std::invalid_argument for a name
// that does not exist, and UnavailableError when the recording does not tell
// about processes.
void complete_filter(const Store &store, const FilterNames &names, Filter &filter,
                     Progress *progress = nullptr);
} // namespace chernobog::trace
