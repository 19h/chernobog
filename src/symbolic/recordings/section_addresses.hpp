#pragma once
#include "trace/mapping.hpp"
#include <algorithm>
#include <unordered_map>

namespace chernobog::symbolic
{
// Where the instructions of a section are in the database.
class SectionAddresses
{
  public:
    // Everything must outlive this.
    SectionAddresses(const trace::Store &store, const trace::Mapping &mapping, size_t segment,
                     const trace::Section &section)
        : mapping_(mapping), section_(section), place_(store.segments()[segment]),
          forms_(store.lane(place_.lane).forms), first_(store.instruction_of(place_.first)),
          stays_(store.history().stays(segment, section.chunk))
    {
    }

    // While the program ran.
    uint64_t recorded(uint32_t position) const
    {
        return forms_[section_.chunk.forms()[section_.path[position]]].address;
    }
    // Nothing when the program of the database does not have it.
    std::optional<uint64_t> find(uint32_t position) { return find(position, recorded(position)); }
    // Of any recorded address, when the instruction at this position is executed.
    std::optional<uint64_t> find(uint32_t position, uint64_t address)
    {
        // The setting can change within a section: the first one begins before there is a
        // program.
        const auto stay =
            std::upper_bound(stays_.begin(), stays_.end(), position,
                             [](uint32_t at, const trace::Stay &each) { return at < each.end; });
        if (const size_t number = size_t(stay - stays_.begin()); number != stay_)
        {
            stay_ = number;
            known_.clear();
        }
        // Most of them repeat themselves.
        const auto [found, is_new] = known_.try_emplace(address);
        if (is_new)
            found->second = mapping_.find_address(
                place_.lane, first_ + position,
                stay == stays_.end() ? std::nullopt : stay->setting.space, address);
        return found->second;
    }

  private:
    const trace::Mapping &mapping_;
    const trace::Section &section_;
    const trace::Store::Segment &place_;
    const trace::rxt::Forms &forms_;
    const uint64_t first_;
    const std::vector<trace::Stay> stays_;
    size_t stay_ = ~size_t(0);
    std::unordered_map<uint64_t, std::optional<uint64_t>> known_;
};
} // namespace chernobog::symbolic
