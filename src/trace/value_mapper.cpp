#include "value_mapper.hpp"
#include "request_parts.hpp"
#include <algorithm>

namespace chernobog::trace
{
uint64_t to_recorded(const Mapping &mapping, uint64_t address)
{
    const std::optional<Filter> filter = mapping.filter(address, address);
    if (!filter)
        throw RequestError("unmapped", "the program does not have the address " +
                                           *Value::address(address).get_text());
    return filter->addresses.front().first;
}

ValueMapper::ValueMapper(const LoadedRecording &recording, const Filter &filter, bool is_program,
                         Progress *progress)
    : recording_(recording), has_images_(!filter.images.empty()), is_program_(is_program),
      settings_(recording.store(), progress), program_(recording.mapping.filter())
{
}

std::optional<uint64_t> ValueMapper::find(const ObservedValue &value, uint64_t event)
{
    const Mapping &mapping = recording_.mapping;
    if (!program_ || value.bytes.size() > 8)
        return std::nullopt;
    const uint64_t number = value.number();
    if (value.is_relative && has_images_)
    {
        const uint64_t address = mapping.address_of(number);
        return is_program_ && number < mapping.database().size ? std::optional<uint64_t>(address)
                                                               : std::nullopt;
    }
    if (!can_be_address(number))
        return std::nullopt;
    return mapping.find_address(recording_.store().execution(event), settings_.setting(event),
                                number);
}

// Most values are not, which is faster to see than where the event ran.
bool ValueMapper::can_be_address(uint64_t number) const
{
    const Mapping &mapping = recording_.mapping;
    if (mapping.choice().base)
        return number - *mapping.choice().base < mapping.database().size;
    const std::vector<LoadedImage> &images = recording_.store().history().images();
    return std::any_of(program_->images.begin(), program_->images.end(),
                       [&](uint32_t image) { return images[image].contains(number); });
}
} // namespace chernobog::trace
