#pragma once
#include "session.hpp"
#include "values.hpp"

namespace chernobog::trace
{
// No instruction is longer.
constexpr size_t longest_instruction = 16;

// How a filter for the program counts an address of the database. Throws a
// RequestError when the program does not have it.
uint64_t to_recorded(const Mapping &mapping, uint64_t address);

// Finds the addresses of the database that observed values are.
class ValueMapper
{
  public:
    // The values were found with this filter, which is about the program or not.
    ValueMapper(const LoadedRecording &recording, const Filter &filter, bool is_program,
                Progress *progress = nullptr);

    // An event had the value.
    std::optional<uint64_t> find(const ObservedValue &value, uint64_t event);

  private:
    bool can_be_address(uint64_t number) const;

    const LoadedRecording &recording_;
    const bool has_images_, is_program_;
    SettingReader settings_;
    const std::optional<Filter> program_;
};
} // namespace chernobog::trace
