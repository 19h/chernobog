#include "value_sets.hpp"
#include <algorithm>
#include <cmath>
#include <map>

namespace chernobog::trace
{
uint64_t ValueSet::checksum_of(const CommonValue &value)
{
    uint64_t result = value.number + 0x9e3779b97f4a7c15 * (uint64_t(value.kind) + 1) +
                      0xd6e8feb86659fd93 * value.image;
    result = (result ^ result >> 30) * 0xbf58476d1ce4e5b9;
    result = (result ^ result >> 27) * 0x94d049bb133111eb;
    return result ^ result >> 31;
}

void ValueSet::drop_entries()
{
    is_many_ = true;
    for (const Entry &entry : entries_)
        checksum_ += entry.count * checksum_of(entry.value);
    entries_ = {};
}

void ValueSet::add_entry(const Entry &entry)
{
    const auto known = std::find_if(entries_.begin(), entries_.end(),
                                    [&](const Entry &other) { return other.value == entry.value; });
    last_ = size_t(known - entries_.begin());
    if (known != entries_.end())
    {
        known->count += entry.count;
        known->event = std::min(known->event, entry.event);
    }
    else if (entries_.size() < most)
        entries_.push_back(entry);
    else
    {
        drop_entries();
        checksum_ += entry.count * checksum_of(entry.value);
    }
}

void ValueSet::add(const Entry &entry)
{
    if (!entry.count)
        return;
    note(entry.value, entry.event);
    known_ += entry.count - 1;
    if (is_many_)
        checksum_ += entry.count * checksum_of(entry.value);
    else
        add_entry(entry);
}

void ValueSet::add(const ValueSet &other)
{
    known_ += other.known_;
    unknown_ += other.unknown_;
    lowest_ = std::min(lowest_, other.lowest_);
    highest_ = std::max(highest_, other.highest_);
    first_event_ = std::min(first_event_, other.first_event_);
    if (other.known_ && other.last_event_ >= last_event_)
    {
        last_event_ = other.last_event_;
        last_value_ = other.last_value_;
    }
    if (other.is_many_)
    {
        drop_entries();
        checksum_ += other.checksum_;
    }
    for (const Entry &entry : other.entries_)
        if (is_many_)
            checksum_ += entry.count * checksum_of(entry.value);
        else
            add_entry(entry);
}

Agreement find_agreement(std::vector<DistinctValues> recordings)
{
    Agreement result;
    result.applicable = uint32_t(recordings.size());
    std::sort(recordings.begin(), recordings.end());
    for (size_t begin = 0, end = 0; begin < recordings.size(); begin = end)
    {
        while (end < recordings.size() && recordings[end] == recordings[begin])
            ++end;
        // Those with too many values are at the front. Known ones tell more.
        const uint32_t count = uint32_t(end - begin);
        if (count > result.agreeing || (count == result.agreeing && result.values.empty()))
        {
            result.agreeing = count;
            result.values = recordings[begin].values;
        }
    }
    return result;
}

ValueDifference ComparedValues::difference() const
{
    ValueDifference result;
    const bool is_many = sides[0].is_many || sides[1].is_many;
    // Then all parts have each value equally often.
    if (is_many && agreement.is_complete())
        return result;
    for (const Value &entry : values)
    {
        const Value::Count &first = entry.sides[0], &second = entry.sides[1];
        // The values of a side with too many are not known.
        result.is_new |= !first.count && !sides[0].is_many;
        result.is_lost |= !second.count && !sides[1].is_many;
        result.has_other_shares |= first.least > second.most || second.least > first.most;
        result.is_same &= first.least == second.most && first.most == second.least;
    }
    if (!is_many)
        return result;
    result.is_same = false;
    result.has_other_shares = false;
    result.is_lost |= !sides[1].is_many;
    result.is_new |= !sides[0].is_many;
    const auto has_more = [&](const Side &one, const Side &other)
    {
        return one.lowest <= one.highest &&
               (other.lowest > other.highest || one.lowest < other.lowest ||
                one.highest > other.highest);
    };
    result.is_lost |= has_more(sides[0], sides[1]);
    result.is_new |= has_more(sides[1], sides[0]);
    return result;
}

double ComparedValues::distance() const
{
    // Without the values, only whether they differ is known.
    if (sides[0].is_many || sides[1].is_many)
        return agreement.is_complete() ? 0 : 1;
    double sum = 0;
    for (const Value &entry : values)
        sum +=
            std::abs(double(entry.sides[0].count) / double(std::max<uint64_t>(sides[0].known, 1)) -
                     double(entry.sides[1].count) / double(std::max<uint64_t>(sides[1].known, 1)));
    return sum / 2;
}

ComparedValues compare_values(const std::array<std::vector<const ValueSet *>, 2> &sides)
{
    ComparedValues result;
    std::map<CommonValue, ComparedValues::Value> values;
    std::vector<DistinctValues> sets;
    for (size_t side = 0; side < 2; ++side)
    {
        ComparedValues::Side &sum = result.sides[side];
        for (uint32_t part = 0; part < sides[side].size(); ++part)
        {
            const ValueSet *const set = sides[side][part];
            if (!set)
                continue;
            sum.unknown += set->unknown();
            if (!set->known())
                continue;
            if (!sum.parts++)
            {
                sum.part = part;
                sum.event = set->first_event();
            }
            sum.known += set->known();
            sum.is_many |= set->is_many();
            sum.lowest = std::min(sum.lowest, set->lowest());
            sum.highest = std::max(sum.highest, set->highest());
            sum.last = sides[side].size() == 1 ? std::optional(set->last()) : std::nullopt;
            sets.push_back({{}, set->checksum(), set->is_many() ? set->known() : 0});
            std::vector<CommonValue> &all = sets.back().values;
            for (const ValueSet::Entry &entry : set->entries())
            {
                all.push_back(entry.value);
                ComparedValues::Value &known = values[entry.value];
                known.value = entry.value;
                ComparedValues::Value::Count &count = known.sides[side];
                const double share = double(entry.count) / double(set->known());
                if (!count.count)
                {
                    // The parts before this one did not have it.
                    count.least = sum.parts == 1 ? share : 0;
                    count.part = part;
                    count.event = entry.event;
                }
                count.count += entry.count;
                count.least = std::min(count.least, share);
                count.most = std::max(count.most, share);
            }
            std::sort(all.begin(), all.end());
            // Neither does this one have the others.
            for (auto &[value, known] : values)
                if (known.sides[side].count && !std::binary_search(all.begin(), all.end(), value))
                    known.sides[side].least = 0;
        }
    }
    for (auto &[value, known] : values)
    {
        for (size_t side = 0; side < 2; ++side)
            if (result.sides[side].is_many)
                known.sides[side] = {};
        if (known.sides[0].count || known.sides[1].count)
            result.values.push_back(known);
    }
    result.agreement = find_agreement(std::move(sets));
    return result;
}
} // namespace chernobog::trace
