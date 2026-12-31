#include "claim_checks.hpp"
#include "coverage.hpp"
#include "invocations.hpp"
#include "request_parts.hpp"
#include "state.hpp"
#include "texts.hpp"
#include "value_mapper.hpp"
#include <algorithm>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <unordered_map>

namespace chernobog::trace
{
namespace
{
using What = Claim::Kind;

constexpr const char *verdict_names[] = {"corroborated", "disagreed", "incomplete", "incomparable"};
constexpr const char *not_there = "the program does not have this address";
// The most executions for which a term is calculated, and the most reads of memory that are
// compared for one claim.
constexpr size_t most_results = size_t(1) << 16, most_reads = size_t(1) << 16;
// The most reads of other memory at the same address that are skipped.
constexpr size_t most_misses = 4096;

// Something in the recording that a claim can be compared with.
struct Observation
{
    bool agrees = false;
    uint64_t event = 0, count = 1;
};

class ClaimChecker
{
  public:
    ClaimChecker(const LoadedRecording &recording, const Filter &scope,
                 const std::vector<Claim> &claims, Progress *progress)
        : recording_(recording), store_(recording.store()), mapping_(recording.mapping),
          config_(store_.recording().config()), scope_(scope), claims_(claims), progress_(progress),
          checks_(claims.size())
    {
    }

    std::vector<ClaimCheck> run()
    {
        if (const std::string problem = mapping_.problem(); !problem.empty())
        {
            for (ClaimCheck &check : checks_)
                refuse(check, problem);
            return std::move(checks_);
        }
        FilterOrder order;
        order.is_program = true;
        order.filter = scope_;
        program_ = make_filter(order, recording_, progress_);
        check_values(find({What::flow, What::value}));
        for (const size_t number : find({What::equal}))
            check_term(claims_[number], checks_[number]);
        for (const size_t number : find({What::memory}))
            check_memory(claims_[number], checks_[number]);
        check_texts(find({What::text}));
        check_unreached(find({What::unreached}));
        check_returns(find({What::no_return}));
        for (size_t number = 0; number < checks_.size(); ++number)
            decide(claims_[number], checks_[number]);
        return std::move(checks_);
    }

  private:
    std::vector<size_t> find(std::initializer_list<What> kinds) const
    {
        std::vector<size_t> numbers;
        for (size_t number = 0; number < claims_.size(); ++number)
            if (std::find(kinds.begin(), kinds.end(), claims_[number].kind) != kinds.end())
                numbers.push_back(number);
        return numbers;
    }

    static void refuse(ClaimCheck &check, const std::string &reason)
    {
        check.verdict = Verdict::incomparable;
        check.reason = reason;
    }

    static void decide(const Claim &claim, ClaimCheck &check)
    {
        // Those with a reason are decided already.
        if (!check.reason.empty())
            return;
        if (check.disagreeing || check.agreeing)
        {
            check.verdict = check.disagreeing ? Verdict::disagreed : Verdict::corroborated;
            return;
        }
        if (check.unknown)
            check.reason = claim.kind == What::no_return
                               ? "the recording does not show what became of the call"
                               : "the recording does not have what is compared";
        else if (check.absent)
            check.reason = "the instruction ran, but did nothing of this kind";
        else if (check.other_code)
            refuse(check, "only other code ran at this address");
        else if (claim.kind == What::text)
            check.reason = "the recording does not show the text";
        else if (claim.kind == What::memory)
            check.reason = "nothing read this memory";
        else
            check.reason = claim.kind == What::unreached
                               ? "it did not run, which does not show that it never does"
                               : "the instruction did not run";
    }

    // Counts an observation. Returns whether its event is the one that is shown now.
    static bool add(ClaimCheck &check, const Observation &seen)
    {
        const bool is_first = !check.agreeing && !check.disagreeing;
        const bool is_better = !seen.agrees && !check.disagreeing;
        // One that disagrees is never replaced by one that agrees.
        const bool is_earlier =
            check.event && seen.event < *check.event && seen.agrees == !check.disagreeing;
        (seen.agrees ? check.agreeing : check.disagreeing) += seen.count;
        if (!is_first && !is_better && !is_earlier)
            return false;
        check.event = seen.event;
        return true;
    }

    // ---- Where something is in the recording ----

    std::optional<uint64_t> to_filter(uint64_t address) const
    {
        const std::optional<Filter> where = mapping_.filter(address, address);
        return where ? std::optional<uint64_t>(where->addresses.front().first) : std::nullopt;
    }

    // Nothing after telling why this cannot be compared.
    std::optional<Probe> make_probe(uint64_t address, const std::optional<DatabaseCode> &code,
                                    const std::string &place, ClaimCheck &check) const
    {
        Probe probe;
        std::string obstacle;
        try
        {
            probe.place = parse_place(config_.architecture, place);
            obstacle = find_obstacle(config_, probe.place);
        }
        catch (const std::invalid_argument &error)
        {
            obstacle = error.what();
        }
        catch (const UnavailableError &error)
        {
            obstacle = error.what();
        }
        std::optional<uint64_t> where = to_filter(address);
        if (where)
            probe.address = *where;
        if (where && probe.place.memory && !probe.place.memory->base)
        {
            where = to_filter(probe.place.memory->address);
            probe.place.memory->address = where.value_or(0);
        }
        if (obstacle.empty() && !where)
            obstacle = not_there;
        if (!obstacle.empty())
        {
            refuse(check, obstacle);
            return std::nullopt;
        }
        probe.code = code;
        return probe;
    }

    bool is_in_scope(const Execution &execution) const
    {
        return execution.event >= scope_.begin && execution.event < scope_.end &&
               (!scope_.lane || execution.lane == *scope_.lane) &&
               (!scope_.context || execution.context == *scope_.context) &&
               (!scope_.window || execution.window == *scope_.window);
    }

    // ---- Values and where execution goes on ----

    static bool is_wanted(const Claim &claim, const ObservedValue &value,
                          const std::optional<uint64_t> &address)
    {
        const auto has = [&](uint64_t number)
        {
            const uint64_t mask = claim.mask.value_or(~uint64_t(0));
            return std::any_of(claim.values.begin(), claim.values.end(),
                               [&](uint64_t wanted) { return !((wanted ^ number) & mask); });
        };
        // One that counts from the image is always an address.
        if (claim.has_addresses || value.is_relative)
            return address && has(*address);
        // The rest of a larger value must be zero.
        const auto &bytes = value.bytes;
        const bool is_small = bytes.size() <= 8 || std::all_of(bytes.begin() + 8, bytes.end(),
                                                               [](uint8_t byte) { return !byte; });
        return (is_small || claim.mask) && has(value.number());
    }

    void add_value(const Claim &claim, ClaimCheck &check, ValueMapper &mapper,
                   const ObservedValue &value, uint64_t event, uint64_t count) const
    {
        const std::optional<uint64_t> address = mapper.find(value, event);
        if (!add(check, {is_wanted(claim, value, address), event, count}))
            return;
        check.value = value;
        check.address = address;
    }

    void check_values(const std::vector<size_t> &numbers)
    {
        // While the program is somewhere else, the same number is another address of the
        // database, or none.
        const bool is_moved = program_.images.size() > 1;
        std::vector<size_t> together, apart;
        for (const size_t number : numbers)
        {
            const Claim &claim = claims_[number];
            const bool is_apart = is_moved && claim.kind == What::value && claim.has_addresses;
            (is_apart ? apart : together).push_back(number);
        }
        check_values(together, program_);
        for (const uint32_t image : program_.images)
        {
            if (apart.empty())
                break;
            Filter part = program_;
            part.images = {image};
            check_values(apart, part);
        }
    }

    // Adds what the executions of the filter have.
    void check_values(const std::vector<size_t> &numbers, const Filter &filter)
    {
        std::vector<Probe> probes;
        // Position of the claim for each group.
        std::vector<size_t> groups;
        for (const size_t number : numbers)
        {
            const Claim &claim = claims_[number];
            const std::string place = claim.kind == What::flow ? "next" : claim.place;
            std::optional<Probe> probe =
                make_probe(*claim.address, claim.code, place, checks_[number]);
            if (!probe)
                continue;
            probe->group = uint32_t(groups.size());
            probes.push_back(std::move(*probe));
            groups.push_back(number);
        }
        if (probes.empty())
            return;
        const std::vector<ValueStatistics> all =
            count_values(store_, filter, probes, groups.size(), usual_values, progress_);
        ValueMapper mapper(recording_, filter, true, progress_);
        for (size_t group = 0; group < groups.size(); ++group)
        {
            const Claim &claim = claims_[groups[group]];
            ClaimCheck &check = checks_[groups[group]];
            const ValueStatistics &found = all[group];
            check.unknown += found.unknown;
            check.absent += found.absent;
            check.other_code += found.different;
            if (!found.values)
            {
                probes[group].group = 0;
                search(claim, check, filter, probes[group], mapper);
                continue;
            }
            for (const ValueCount &entry : *found.values)
                add_value(claim, check, mapper, entry.value, entry.first, entry.count);
        }
    }

    // Looks at one execution after the other until something disagrees, because there are too
    // many different values to count them.
    void search(const Claim &claim, ClaimCheck &check, const Filter &filter, const Probe &probe,
                ValueMapper &mapper) const
    {
        std::optional<uint64_t> from = scope_.begin;
        while (from)
        {
            const ValueList list =
                list_values(store_, filter, {probe}, *from, usual_values, progress_);
            for (const ValueAt &entry : list.values)
            {
                if (entry.state != ValueState::known)
                    continue;
                add_value(claim, check, mapper, entry.value, entry.event, 1);
                if (!check.disagreeing)
                    continue;
                check.is_limited = true;
                return;
            }
            from = list.next;
        }
    }

    // ---- Terms ----

    void check_term(const Claim &claim, ClaimCheck &check) const
    {
        // The result comes first, and then the inputs.
        std::vector<Probe> probes;
        const auto add_probe =
            [&](uint64_t address, const std::optional<DatabaseCode> &code, const std::string &place)
        {
            std::optional<Probe> probe = make_probe(address, code, place, check);
            if (probe)
                probes.push_back(std::move(*probe));
        };
        add_probe(*claim.address, claim.code, claim.place);
        for (const Claim::Input &input : claim.inputs)
            add_probe(input.address, input.code, input.place);
        if (probes.size() != claim.inputs.size() + 1)
            return;
        // The last inputs of each context of a lane.
        std::map<std::pair<uint32_t, uint64_t>, Inputs> contexts;
        size_t results = 0;
        std::optional<uint64_t> from = scope_.begin;
        while (from)
        {
            const ValueList list =
                list_values(store_, program_, probes, *from, usual_values, progress_);
            for (size_t at = 0; at < list.values.size();)
            {
                size_t end = at;
                while (end < list.values.size() && list.values[end].event == list.values[at].event)
                    ++end;
                const Execution execution = store_.execution(list.values[at].event);
                Inputs &inputs = contexts[{execution.lane, execution.context}];
                inputs.resize(claim.inputs.size());
                const ValueAt *result = nullptr;
                for (; at < end; ++at)
                {
                    const ValueAt &entry = list.values[at];
                    if (!entry.probe)
                        result = &entry;
                    else
                        inputs[entry.probe - 1] =
                            entry.state == ValueState::known
                                ? std::optional<uint64_t>(entry.value.number())
                                : std::nullopt;
                }
                if (!result)
                    continue;
                add_result(claim, check, *result, inputs);
                // The next result has inputs of its own.
                inputs.clear();
                if (++results < most_results)
                    continue;
                check.is_limited = true;
                return;
            }
            from = list.next;
        }
    }

    using Inputs = std::vector<std::optional<uint64_t>>;
    static void add_result(const Claim &claim, ClaimCheck &check, const ValueAt &result,
                           const Inputs &inputs)
    {
        if (result.state == ValueState::absent || result.state == ValueState::different)
        {
            ++(result.state == ValueState::absent ? check.absent : check.other_code);
            return;
        }
        std::vector<uint64_t> values;
        for (const std::optional<uint64_t> &input : inputs)
            if (input)
                values.push_back(*input);
        const std::optional<uint64_t> expected =
            result.state == ValueState::known && values.size() == inputs.size()
                ? calculate(claim.term, values)
                : std::nullopt;
        if (!expected)
        {
            ++check.unknown;
            return;
        }
        const uint64_t mask = ~uint64_t(0) >> (64 - claim.term.bits);
        if (!add(check, {(result.value.number() & mask) == *expected, result.event}))
            return;
        check.value = result.value;
        check.expected = expected;
        check.inputs = std::move(values);
    }

    // ---- Memory ----

    void check_memory(const Claim &claim, ClaimCheck &check) const
    {
        if (!config_.has(rxt::Capability::reads))
            return refuse(check, "the recording does not have what is read");
        const uint64_t last = *claim.address + (claim.bytes.size() - 1);
        const std::optional<Filter> where = mapping_.filter(*claim.address, last);
        if (!where || last < *claim.address)
            return refuse(check, not_there);
        // Where it was loaded, which can be several places.
        const uint64_t place = where->addresses.front().first;
        std::set<uint64_t> starts;
        for (const uint32_t image : program_.images)
            starts.insert(store_.history().images()[image].module.base + place);
        if (program_.images.empty())
            starts.insert(place);
        // The recording finds the uses of one address space at a time.
        std::vector<std::vector<uint32_t>> spaces;
        for (const uint32_t space : program_.spaces)
            spaces.push_back({space});
        if (spaces.empty())
            spaces.emplace_back();
        // Pages of a machine can be in several address spaces.
        std::set<std::pair<uint64_t, uint64_t>> seen;
        for (uint32_t lane = 0; lane < store_.recording().lanes().size(); ++lane)
            for (const uint64_t start : starts)
                for (const std::vector<uint32_t> &space : spaces)
                {
                    if (scope_.lane && lane != *scope_.lane)
                        continue;
                    Filter reads = scope_;
                    reads.lane = lane;
                    reads.spaces = space;
                    reads.accesses.push_back(
                        {{start, start + (claim.bytes.size() - 1)}, true, false});
                    compare_reads(claim, check, reads, seen);
                }
    }

    void compare_reads(const Claim &claim, ClaimCheck &check, const Filter &reads,
                       std::set<std::pair<uint64_t, uint64_t>> &seen) const
    {
        const AddressRange &range = reads.accesses.front().addresses;
        const EventMapper mapper(recording_);
        SettingReader settings(store_, progress_);
        const Query query(store_, reads, progress_);
        // Something else can have been there before the program was loaded.
        std::optional<uint64_t> event = query.next(scope_.begin, progress_);
        for (size_t misses = 0; event; event = query.next(*event + 1, progress_))
        {
            if (mapper.find(*event, settings.setting(*event).space, range.first) == claim.address)
                break;
            if (++misses < most_misses)
                continue;
            check.is_limited = true;
            return;
        }
        MemoryUseOrder order;
        order.has_writes = order.has_changes = order.has_gaps = false;
        order.limit = usual_values;
        while (event)
        {
            order.event = *event;
            const MemoryUses found =
                store_.states().memory_uses(*event, range, false, order, progress_);
            for (const MemoryUse &use : found.uses)
            {
                if (!use.event || !use.address || !use.size ||
                    !is_in_scope(store_.execution(*use.event)) ||
                    !seen.emplace(*use.event, *use.address).second)
                    continue;
                if (seen.size() > most_reads)
                {
                    check.is_limited = true;
                    return;
                }
                compare_read(claim, check, range, use);
            }
            event = found.next;
        }
    }

    static void compare_read(const Claim &claim, ClaimCheck &check, const AddressRange &range,
                             const MemoryUse &use)
    {
        if (use.bytes.empty())
        {
            ++check.unknown;
            return;
        }
        bool agrees = true;
        for (size_t at = 0; at < use.bytes.size(); ++at)
        {
            const uint64_t offset = *use.address + at - range.first;
            agrees &= offset >= claim.bytes.size() || claim.bytes[size_t(offset)] == use.bytes[at];
        }
        if (add(check, {agrees, *use.event}))
            check.value = ObservedValue{use.bytes};
    }

    // ---- Texts ----

    void check_texts(const std::vector<size_t> &numbers)
    {
        if (numbers.empty())
            return;
        const Texts *texts = nullptr;
        try
        {
            texts = &store_.texts(progress_);
        }
        catch (const UnavailableError &error)
        {
            for (const size_t number : numbers)
                refuse(checks_[number], error.what());
            return;
        }
        // Claims about a place, and those about a text wherever it is.
        std::multimap<uint64_t, size_t> places;
        std::unordered_multimap<std::string, size_t> contents;
        for (const size_t number : numbers)
            if (claims_[number].address)
                places.emplace(*claims_[number].address, number);
            else
                contents.emplace(claims_[number].text, number);
        const EventMapper mapper(recording_);
        SettingReader settings(store_, progress_);
        for (const Text &text : texts->list())
        {
            Progress::check(progress_);
            const std::optional<uint64_t> address =
                places.empty()
                    ? std::nullopt
                    : mapper.find(text.first, settings.setting(text.first).space, text.address);
            const auto [begin, end] =
                address ? places.equal_range(*address) : std::pair(places.end(), places.end());
            if ((begin == end && contents.empty()) || !is_in_scope(store_.execution(text.first)))
                continue;
            const std::string found = texts->read(text);
            for (auto place = begin; place != end; ++place)
                compare_text(claims_[place->second], checks_[place->second], text, found);
            const auto [first, last] = contents.equal_range(found);
            for (auto same = first; same != last; ++same)
                compare_text(claims_[same->second], checks_[same->second], text, found);
        }
        forgive_texts(numbers);
    }

    // Another function can have put another text there. That says nothing about the text of a
    // function that did not run.
    void forgive_texts(const std::vector<size_t> &numbers)
    {
        Filter filter = program_;
        filter.addresses.clear();
        std::vector<std::pair<size_t, std::optional<uint64_t>>> doubtful;
        for (const size_t number : numbers)
        {
            if (!checks_[number].disagreeing || !claims_[number].function)
                continue;
            doubtful.emplace_back(number, to_filter(*claims_[number].function));
            if (const std::optional<uint64_t> &where = doubtful.back().second)
                filter.addresses.push_back({*where, *where});
        }
        std::vector<CoveredCode> code;
        if (!filter.addresses.empty())
            code = find_code(store_, filter, CoverageDetails{false, false}, progress_);
        for (const auto &[number, where] : doubtful)
        {
            const uint64_t function = *claims_[number].function;
            if (where &&
                std::any_of(
                    code.begin(), code.end(), [&](const CoveredCode &entry)
                    { return entry.executions && mapping_.address_of(entry.address) == function; }))
                continue;
            ClaimCheck &check = checks_[number];
            check = {};
            check.reason = "the function with this text did not run";
        }
    }

    static void compare_text(const Claim &claim, ClaimCheck &check, const Text &text,
                             const std::string &found)
    {
        const bool is_same = found == claim.text;
        // Others at the same place do not refute that this one was there, too.
        if (!is_same && check.agreeing)
            return;
        if (is_same && check.disagreeing)
        {
            check.disagreeing = 0;
            check.event.reset();
        }
        // The recording can have only a part of it.
        if (!is_same && !text.is_complete() && claim.text.find(found) != std::string::npos)
            ++check.unknown;
        else if (add(check, {is_same, text.first}))
            check.text = found;
    }

    // ---- Code that runs, and calls that come back ----

    void check_unreached(const std::vector<size_t> &numbers)
    {
        Filter filter = program_;
        filter.addresses.clear();
        std::vector<size_t> known;
        for (const size_t number : numbers)
        {
            const Claim &claim = claims_[number];
            const std::optional<Filter> where = mapping_.filter(*claim.address, claim.last);
            if (!where)
            {
                refuse(checks_[number], not_there);
                continue;
            }
            filter.addresses.insert(filter.addresses.end(), where->addresses.begin(),
                                    where->addresses.end());
            known.push_back(number);
        }
        if (known.empty())
            return;
        const std::vector<CoveredCode> code =
            find_code(store_, filter, CoverageDetails{false, true}, progress_);
        const auto comes_before = [&](const CoveredCode &entry, uint64_t address)
        { return mapping_.address_of(entry.address) < address; };
        for (const size_t number : known)
        {
            const Claim &claim = claims_[number];
            ClaimCheck &check = checks_[number];
            for (auto entry =
                     std::lower_bound(code.begin(), code.end(), *claim.address, comes_before);
                 entry != code.end() && mapping_.address_of(entry->address) <= claim.last; ++entry)
                if (claim.code && mapping_.address_of(entry->address) == *claim.address &&
                    compare_code(*entry->form, *claim.code) == CodeMatch::different)
                    check.other_code += entry->executions;
                else if (entry->executions)
                    add(check, {false, entry->first, entry->executions});
        }
    }

    void check_returns(const std::vector<size_t> &numbers)
    {
        Filter filter = program_;
        filter.addresses.clear();
        std::multimap<uint64_t, size_t> calls;
        for (const size_t number : numbers)
        {
            const uint64_t address = *claims_[number].address;
            const std::optional<uint64_t> where = to_filter(address);
            if (!where)
            {
                refuse(checks_[number], not_there);
                continue;
            }
            filter.addresses.push_back({*where, *where});
            calls.emplace(address, number);
        }
        if (calls.empty())
            return;
        std::mutex mutex;
        const auto take = [&](const std::vector<const Invocation *> &found)
        {
            const EventMapper mapper(recording_);
            for (const Invocation *const call : found)
            {
                if (!call->caller || !call->site)
                    continue;
                const std::optional<uint64_t> address =
                    mapper.find(*call->caller, call->space, *call->site);
                if (!address)
                    continue;
                const Execution execution = store_.execution(*call->caller);
                const std::lock_guard<std::mutex> lock(mutex);
                const auto [begin, end] = calls.equal_range(*address);
                for (auto entry = begin; entry != end; ++entry)
                    compare_call(claims_[entry->second], checks_[entry->second], *call, execution);
            }
        };
        try
        {
            store_.invocations(progress_).visit(filter, take, progress_);
        }
        catch (const UnavailableError &error)
        {
            for (const auto &entry : calls)
                refuse(checks_[entry.second], error.what());
        }
    }

    static void compare_call(const Claim &claim, ClaimCheck &check, const Invocation &call,
                             const Execution &execution)
    {
        if (claim.code && compare_code(*execution.form, *claim.code) == CodeMatch::different)
        {
            ++check.other_code;
            return;
        }
        // `longjmp` for example goes on elsewhere.
        const bool is_over =
            call.end == Invocation::End::ended || call.end == Invocation::End::left;
        const bool is_back = call.end == Invocation::End::returned;
        if (call.is_certain() && (is_over || is_back))
            add(check, {is_over, *call.caller});
        else
            ++check.unknown;
    }

    const LoadedRecording &recording_;
    const Store &store_;
    const Mapping &mapping_;
    const rxt::Config &config_;
    const Filter &scope_;
    const std::vector<Claim> &claims_;
    Progress *const progress_;
    std::vector<ClaimCheck> checks_;
    // Everything of the program that is in the scope.
    Filter program_;
};
} // namespace

const char *name_of(Verdict verdict) { return verdict_names[size_t(verdict)]; }

std::optional<Verdict> find_verdict(const std::string &name)
{
    for (size_t at = 0; at < std::size(verdict_names); ++at)
        if (name == verdict_names[at])
            return Verdict(at);
    return std::nullopt;
}

std::vector<ClaimCheck> check_claims(const LoadedRecording &recording, const Filter &scope,
                                     const std::vector<Claim> &claims, Progress *progress)
{
    return ClaimChecker(recording, scope, claims, progress).run();
}
} // namespace chernobog::trace
