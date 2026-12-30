#include "coverage.hpp"
#include <algorithm>
#include <set>
#include <tuple>

namespace chernobog::trace
{
namespace
{
using Codes = std::vector<CoveredCode>::const_iterator;

auto site_of(const CoveredCode &code)
{
    return std::tie(code.address, code.form->mode, code.form->bytes);
}

// The end of the code at the same address.
Codes end_of_address(Codes code, Codes end)
{
    return std::find_if(code, end, [address = code->address](const CoveredCode &other)
                        { return other.address != address; });
}

// How many different instructions there are at an address. One recording can
// know less about the same instruction than another.
uint32_t count_versions(Codes begin, Codes end)
{
    if (end - begin == 1)
        return 1;
    const bool has_bytes =
        std::any_of(begin, end, [](const CoveredCode &code) { return !code.form->bytes.empty(); });
    const bool has_modes = std::all_of(begin, end, [](const CoveredCode &code)
                                       { return code.form->mode != rxt::unknown_mode; });
    std::set<std::tuple<uint8_t, std::vector<uint8_t>>> versions;
    for (Codes code = begin; code != end; ++code)
        if (!has_bytes || !code->form->bytes.empty())
            versions.emplace(has_modes ? code->form->mode : rxt::unknown_mode, code->form->bytes);
    return uint32_t(versions.size());
}
} // namespace

std::vector<CoveredCode> find_code(const Store &store, const Filter &filter,
                                   CoverageDetails details, Progress *progress)
{
    std::vector<CoveredCode> found;
    const auto add = [&](const Filter &wanted, uint64_t base)
    {
        using Numbers = std::vector<std::vector<uint64_t>>;
        const Query query(store, wanted, progress);
        const Numbers executions = query.executions(progress);
        const Numbers failures = details.failures ? query.failures(progress) : Numbers();
        const Numbers first = details.first ? query.first_events(progress) : Numbers();
        for (size_t lane = 0; lane < executions.size(); ++lane)
            for (size_t number = 0; number < executions[lane].size(); ++number)
            {
                if (!executions[lane][number])
                    continue;
                const rxt::Form &form = store.lane(lane).forms[number];
                CoveredCode code{form.address - base, &form, executions[lane][number]};
                if (details.failures)
                    code.failures = failures[lane][number];
                if (details.first)
                    code.first = first[lane][number];
                found.push_back(code);
            }
    };
    if (filter.images.empty())
        add(filter, 0);
    // One after the other, because another image can be loaded at the same
    // addresses later.
    std::vector<uint32_t> images = filter.images;
    std::sort(images.begin(), images.end());
    images.erase(std::unique(images.begin(), images.end()), images.end());
    for (const uint32_t image : images)
    {
        Filter wanted = filter;
        wanted.images = {image};
        add(wanted, store.history(progress).images().at(image).module.base);
    }
    std::sort(found.begin(), found.end(), [](const CoveredCode &first, const CoveredCode &second)
              { return site_of(first) < site_of(second); });
    // Forms of the same instruction differ only in what it did.
    std::vector<CoveredCode> code;
    for (const CoveredCode &entry : found)
    {
        if (code.empty() || site_of(code.back()) != site_of(entry))
        {
            code.push_back(entry);
            continue;
        }
        CoveredCode &same = code.back();
        same.executions += entry.executions;
        same.failures += entry.failures;
        same.first = std::min(same.first, entry.first);
    }
    return code;
}

std::vector<CoveredCode> combine_code(std::vector<std::vector<CoveredCode>> recordings,
                                      size_t wanted, bool shared)
{
    std::vector<CoveredCode> all;
    for (size_t recording = 0; recording < recordings.size(); ++recording)
    {
        for (CoveredCode &code : recordings[recording])
            code.recording = uint32_t(recording);
        all.insert(all.end(), recordings[recording].begin(), recordings[recording].end());
        recordings[recording] = {};
    }
    std::sort(all.begin(), all.end(),
              [](const CoveredCode &first, const CoveredCode &second)
              {
                  return std::tie(first.address, first.recording, first.form->mode,
                                  first.form->bytes) < std::tie(second.address, second.recording,
                                                                second.form->mode,
                                                                second.form->bytes);
              });
    std::vector<CoveredCode> kept;
    for (Codes code = all.begin(); code != all.end();)
    {
        const Codes end = end_of_address(code, all.end());
        // They ascend, so that the last one tells whether another recording has
        // the address.
        size_t recorded = 1;
        for (Codes next = code + 1; next != end; ++next)
            recorded += next->recording != next[-1].recording;
        if (end[-1].recording < wanted && (!shared || recorded == wanted))
            kept.insert(kept.end(), code, end);
        code = end;
    }
    return kept;
}

std::vector<CoveredAddress> join_code(const std::vector<CoveredCode> &code)
{
    std::vector<CoveredAddress> addresses;
    for (auto entry = code.begin(); entry != code.end();)
    {
        const auto end = end_of_address(entry, code.end());
        CoveredAddress covered;
        covered.address = entry->address;
        covered.versions = count_versions(entry, end);
        for (uint32_t recording = entry->recording; entry != end; ++entry)
        {
            covered.size = std::max(covered.size, uint32_t(entry->form->bytes.size()));
            covered.executions += entry->executions;
            covered.failures += entry->failures;
            covered.first = std::min(covered.first, entry->first);
            covered.recordings += entry->recording != recording;
            recording = entry->recording;
        }
        addresses.push_back(covered);
    }
    return addresses;
}

std::vector<CoveredAddress> find_coverage(const Store &store, const Filter &filter,
                                          CoverageDetails details, Progress *progress)
{
    return join_code(find_code(store, filter, details, progress));
}

std::vector<CoveredRange> join_coverage(const std::vector<CoveredAddress> &addresses)
{
    std::vector<CoveredRange> ranges;
    // The last address that the last range covers.
    uint64_t last = 0;
    for (const CoveredAddress &entry : addresses)
    {
        const uint64_t size = std::max<uint64_t>(entry.size, 1);
        // Code at the end of the address space can continue at its start.
        const uint64_t covered = std::min(size - 1, ~entry.address) + entry.address;
        // Instructions can overlap.
        if (ranges.empty() || (entry.address > last && entry.address - last > 1))
        {
            ranges.emplace_back().begin = entry.address;
            last = covered;
        }
        last = std::max(last, covered);
        CoveredRange &range = ranges.back();
        range.end = last + 1;
        ++range.instructions;
        range.executions += entry.executions;
        range.failures += entry.failures;
        range.first = std::min(range.first, entry.first);
    }
    return ranges;
}
} // namespace chernobog::trace
