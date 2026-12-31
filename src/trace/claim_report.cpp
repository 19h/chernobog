#include "claim_report.hpp"
#include "report_parts.hpp"
#include <algorithm>
#include <array>

namespace chernobog::trace
{
namespace
{
constexpr size_t verdict_count = size_t(Verdict::incomparable) + 1;

Value describe_address(const std::optional<uint64_t> &address)
{
    return address ? Value::address(*address) : Value();
}

// The recording that the row of a claim is about: the first one that decides it as all of
// them together do.
const RecordedChecks &choose_recording(const std::vector<RecordedChecks> &recordings, size_t claim)
{
    const Verdict verdict = join_verdicts(recordings, claim);
    return *std::find_if(recordings.begin(), recordings.end(), [&](const RecordedChecks &entry)
                         { return entry.checks[claim].verdict == verdict; });
}

// Finds where the events are that decide claims.
class EventWriter
{
  public:
    EventWriter(const LoadedRecording &recording, Progress *progress)
        : store_(recording.store()), settings_(store_, progress)
    {
    }

    void set(Value &row, const ClaimCheck &check)
    {
        if (!check.event)
        {
            for (const char *const name :
                 {"event", "lane", "process", "context", "window", "address", "module", "offset"})
                row.set(name, Value());
            row.set("observed", Value());
            return;
        }
        const Execution execution = store_.execution(*check.event);
        const Setting setting = settings_.setting(*check.event);
        const std::optional<uint32_t> image = settings_.image(execution, setting);
        const History &history = store_.history();
        row.set("event", Value::number(*check.event));
        row.set("lane", Value::number(execution.lane));
        row.set("process", describe_process(history, setting.space));
        row.set("context", describe_context(execution.context));
        row.set("window", Value::number(execution.window));
        set_address(row, history, execution.form->address, image);
        Value observed;
        if (check.text)
            observed = Value::text(*check.text);
        else if (check.value && check.value->bytes.size() > 8)
            observed =
                Value::text(wide_number({check.value->bytes.begin(), check.value->bytes.end()}));
        else if (check.value)
            // One that counts from the image has the address that the instruction used.
            observed = Value::address(
                check.value->number() +
                (check.value->is_relative && image ? history.images()[*image].module.base : 0));
        row.set("observed", std::move(observed));
    }

  private:
    const Store &store_;
    SettingReader settings_;
};

Value describe_inputs(const Claim &claim, const ClaimCheck &check)
{
    if (check.inputs.empty())
        return {};
    Value inputs = Value::object();
    for (size_t at = 0; at < check.inputs.size(); ++at)
        // The same place can be there at several instructions.
        if (!inputs.find(claim.inputs[at].name))
            inputs.set(claim.inputs[at].name, Value::address(check.inputs[at]));
    return inputs;
}
} // namespace

Verdict join_verdicts(const std::vector<RecordedChecks> &recordings, size_t claim)
{
    for (const Verdict verdict : {Verdict::disagreed, Verdict::corroborated, Verdict::incomplete})
        for (const RecordedChecks &entry : recordings)
            if (entry.checks[claim].verdict == verdict)
                return verdict;
    return Verdict::incomparable;
}

Standing find_standing(const Claim &claim, const std::vector<RecordedChecks> &recordings,
                       size_t number)
{
    if (join_verdicts(recordings, number) == Verdict::disagreed)
        return Standing::contradicted;
    if (claim.basis == Claim::Basis::proof)
        return Standing::proven;
    const auto agreeing =
        std::count_if(recordings.begin(), recordings.end(), [&](const RecordedChecks &entry)
                      { return entry.checks[number].verdict == Verdict::corroborated; });
    return !agreeing ? Standing::unknown : agreeing > 1 ? Standing::consensus : Standing::observed;
}

StateReport describe_checks(const ChosenClaims &claims,
                            const std::vector<RecordedChecks> &recordings, const ClaimOrder &order,
                            Progress *progress)
{
    StateReport report;
    report.table.columns = {"claim",
                            "kind",
                            "database_address",
                            "says",
                            "basis",
                            "source",
                            "detail",
                            "function",
                            "result",
                            "reason",
                            "standing",
                            "agreeing",
                            "disagreeing",
                            "unknown",
                            "absent",
                            "other_code",
                            "limited",
                            "recording",
                            "recordings_applicable",
                            "recordings_missing",
                            "recordings_agreeing",
                            "recordings_disagreeing",
                            "event",
                            "lane",
                            "process",
                            "context",
                            "window",
                            "address",
                            "module",
                            "offset",
                            "observed",
                            "database_observed",
                            "expected",
                            "inputs"};
    std::array<uint64_t, verdict_count> counts{};
    std::vector<EventWriter> writers;
    for (const RecordedChecks &entry : recordings)
        writers.emplace_back(*entry.recording, progress);
    uint64_t wanted = 0;
    for (size_t number = 0; number < claims.claims.size(); ++number)
    {
        Progress::check(progress);
        const Claim &claim = claims.claims[number];
        const Verdict verdict = join_verdicts(recordings, number);
        ++counts[size_t(verdict)];
        if (!order.verdicts.empty() && std::find(order.verdicts.begin(), order.verdicts.end(),
                                                 verdict) == order.verdicts.end())
            continue;
        if (wanted++ < order.from)
            continue;
        if (report.table.rows.size() == order.limit)
        {
            if (report.table.next.is_missing())
                report.table.next = Value::number(wanted - 1);
            continue;
        }
        const RecordedChecks &chosen = choose_recording(recordings, number);
        const ClaimCheck &check = chosen.checks[number];
        const auto count = [&](Verdict wanted_verdict)
        {
            return uint64_t(
                std::count_if(recordings.begin(), recordings.end(), [&](const RecordedChecks &entry)
                              { return entry.checks[number].verdict == wanted_verdict; }));
        };
        const uint64_t agreeing = count(Verdict::corroborated),
                       disagreeing = count(Verdict::disagreed);
        Value row = Value::object();
        row.set("claim", Value::number(claims.numbers[number]));
        row.set("kind", Value::text(name_of(claim.kind)));
        row.set("database_address", describe_address(claim.address));
        row.set("says", Value::text(order.texts[number]));
        row.set("basis", Value::text(name_of(claim.basis)));
        row.set("source", claim.source.empty() ? Value() : Value::text(claim.source));
        row.set("detail", claim.detail.empty() ? Value() : Value::text(claim.detail));
        row.set("function", describe_address(claim.function));
        row.set("result", Value::text(name_of(verdict)));
        row.set("reason", check.reason.empty() ? Value() : Value::text(check.reason));
        row.set("standing", Value::text(name_of(find_standing(claim, recordings, number))));
        row.set("agreeing", Value::number(check.agreeing));
        row.set("disagreeing", Value::number(check.disagreeing));
        row.set("unknown", Value::number(check.unknown));
        row.set("absent", Value::number(check.absent));
        row.set("other_code", Value::number(check.other_code));
        row.set("limited", Value::boolean(check.is_limited));
        row.set("recording", chosen.number ? Value::number(chosen.number) : Value());
        row.set("recordings_applicable", Value::number(agreeing + disagreeing));
        row.set("recordings_missing", Value::number(recordings.size() - agreeing - disagreeing));
        row.set("recordings_agreeing", Value::number(agreeing));
        row.set("recordings_disagreeing", Value::number(disagreeing));
        writers[size_t(&chosen - recordings.data())].set(row, check);
        row.set("database_observed", describe_address(check.address));
        row.set("expected", describe_address(check.expected));
        row.set("inputs", describe_inputs(claim, check));
        report.table.rows.push_back(std::move(row));
    }
    report.facts = Value::object();
    for (size_t verdict = 0; verdict < verdict_count; ++verdict)
        report.facts.set(name_of(Verdict(verdict)), Value::number(counts[verdict]));
    report.facts.set("count", Value::number(wanted));
    return report;
}
} // namespace chernobog::trace
