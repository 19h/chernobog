#include "code_versions.hpp"
#include <algorithm>
#include <tuple>

namespace chernobog::trace
{
namespace
{
// A version, and the number of the use that is its first event.
struct Entry
{
    CodeVersion version;
    size_t use = 0;

    auto site() const
    {
        const rxt::Form &form = *version.form;
        return std::tie(form.address, form.mode, form.bytes);
    }
    const rxt::List<uint8_t> &bytes() const { return version.form->bytes; }

    // For the same instruction.
    void add(const Entry &other)
    {
        version.executions += other.version.executions;
        version.last = std::max(version.last, other.version.last);
        version.versions = std::max(version.versions, other.version.versions);
        if (other.version.first >= version.first)
            return;
        version.first = other.version.first;
        version.place = other.version.place;
        use = other.use;
    }
};

// Joins entries from `begin` on that are the same instruction.
void join(std::vector<Entry> &list, size_t begin)
{
    std::sort(list.begin() + ptrdiff_t(begin), list.end(),
              [](const Entry &one, const Entry &other) { return one.site() < other.site(); });
    size_t count = begin;
    for (size_t at = begin; at < list.size(); ++at)
        if (count > begin && list[count - 1].site() == list[at].site())
            list[count - 1].add(list[at]);
        else
            list[count++] = list[at];
    list.resize(count);
}

// The instructions of every lane.
std::vector<Entry> list_code(const Store &store, const Filter &filter, Progress *progress)
{
    const Query query(store, filter, progress);
    const std::vector<std::vector<uint64_t>> executions = query.executions(progress),
                                             first = query.first_events(progress),
                                             last = query.last_events(progress);
    std::vector<Entry> list;
    for (size_t lane = 0; lane < executions.size(); ++lane)
    {
        const size_t begin = list.size();
        for (size_t form = 0; form < executions[lane].size(); ++form)
        {
            if (!executions[lane][form])
                continue;
            CodeVersion &version = list.emplace_back().version;
            version.form = &store.lane(lane).forms[form];
            version.executions = executions[lane][form];
            version.first = first[lane][form];
            version.last = last[lane][form];
        }
        // Forms of the same instruction differ only in what it did.
        join(list, begin);
    }
    return list;
}

// Whether two instructions can be the same bytes. The mode of the processor decides how
// many of them it takes.
bool agree(const rxt::List<uint8_t> &one, const rxt::List<uint8_t> &other)
{
    const size_t common = std::min(one.size(), other.size());
    return std::equal(one.begin(), one.begin() + common, other.begin());
}

// Tells for each instruction how many different ones its memory had.
void count_versions(std::vector<Entry> &list)
{
    std::sort(list.begin(), list.end(),
              [](const Entry &one, const Entry &other)
              {
                  if (!(one.version.place == other.version.place))
                      return one.version.place < other.version.place;
                  return one.bytes() < other.bytes();
              });
    for (size_t begin = 0, end = 0; begin < list.size(); begin = end)
    {
        uint32_t versions = 1;
        for (++end; end < list.size() && list[end].version.place == list[begin].version.place;
             ++end)
            // A shorter one comes directly before those that begin with it.
            versions += !agree(list[end - 1].bytes(), list[end].bytes());
        for (size_t at = begin; at < end; ++at)
            list[at].version.versions = versions;
    }
}
} // namespace

std::vector<CodeVersion> find_versions(const Store &store, const Filter &filter, Progress *progress)
{
    const rxt::Config &config = store.recording().config();
    if (!config.has(rxt::Capability::instruction_bytes))
        throw UnavailableError("the recording does not have the bytes of instructions");
    std::vector<Entry> list = list_code(store, filter, progress);
    std::vector<CodeUse> uses;
    for (Entry &entry : list)
    {
        entry.use = uses.size();
        uses.push_back({entry.version.first, entry.version.form});
    }
    const CodeSources sources(store, std::move(uses), progress);
    for (Entry &entry : list)
        entry.version.place = sources.places()[entry.use];
    count_versions(list);
    // Several processes can have it.
    join(list, 0);
    std::sort(list.begin(), list.end(),
              [](const Entry &one, const Entry &other)
              {
                  return std::tie(one.version.form->address, one.version.first) <
                         std::tie(other.version.form->address, other.version.first);
              });

    std::vector<CodeSource> found(list.size());
    if (config.has(rxt::Capability::writes))
    {
        std::vector<size_t> wanted;
        for (const Entry &entry : list)
            wanted.push_back(entry.use);
        found = sources.find(wanted);
    }
    std::vector<CodeVersion> versions;
    versions.reserve(list.size());
    for (size_t at = 0; at < list.size(); ++at)
    {
        versions.push_back(list[at].version);
        versions.back().source = found[at];
    }
    return versions;
}
} // namespace chernobog::trace
