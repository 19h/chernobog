#include "claim_request.hpp"
#include "claim_report.hpp"
#include "comparisons.hpp"
#include "state_request.hpp"
#include "value_mapper.hpp"

namespace chernobog::trace
{
namespace
{
ClaimChoice read_claim_choice(Options &options)
{
    ClaimChoice choice;
    choice.addresses = options.addresses("address");
    for (const std::string &name : options.texts("kind"))
    {
        const std::optional<Claim::Kind> kind = find_claim_kind(name);
        if (!kind)
            throw std::invalid_argument("\"" + name + "\" is no kind of claims");
        choice.kinds.push_back(*kind);
    }
    return choice;
}

std::vector<Verdict> read_verdicts(Options &options)
{
    std::vector<Verdict> verdicts;
    for (const std::string &name : options.texts("result"))
    {
        const std::optional<Verdict> verdict = find_verdict(name);
        if (!verdict)
            throw std::invalid_argument(
                "\"" + name + "\" is not corroborated, disagreed, incomplete or incomparable");
        verdicts.push_back(*verdict);
    }
    return verdicts;
}

// Those of the question, or everything that the database knows about some functions.
ClaimCollection read_claims(Options &options, DatabaseReader &database)
{
    const std::vector<uint64_t> functions = options.numbers("function");
    const bool decompiles = options.flag("decompile");
    if (decompiles && functions.empty())
        throw std::invalid_argument("\"decompile\" needs a \"function\"");
    if (!options.has("claims"))
        return database.claims(functions, decompiles);
    if (!functions.empty())
        throw std::invalid_argument("\"function\" does not fit \"claims\"");
    ClaimCollection result;
    for (Options &entry : options.objects("claims"))
    {
        Claim &claim = result.claims.emplace_back(read_claim(entry));
        // Other code at the address says nothing about it.
        if (claim.address && !claim.code && claim.kind != Claim::Kind::memory &&
            claim.kind != Claim::Kind::text)
            claim.code = database.read(*claim.address, longest_instruction);
        for (Claim::Input &input : claim.inputs)
            if (!input.code)
                input.code = database.read(input.address, longest_instruction);
    }
    return result;
}
} // namespace

Value ask_consistency(const Context &context, Options &options)
{
    const ClaimChoice choice = read_claim_choice(options);
    ClaimCollection collection = read_claims(options, context.database);
    const ChosenClaims claims = choose_claims(std::move(collection.claims), choice);
    if (options.flag("export"))
    {
        options.finish();
        Value result = Value::object();
        result.set("schema", Value::number(report_schema));
        result.set("claims_complete", Value::boolean(collection.is_complete));
        const Value file = describe_claims({context.session.program(), claims.claims});
        for (const auto &[name, member] : *file.members())
            result.set(name, member);
        return result;
    }

    const std::vector<const Attachment *> attachments =
        read_recordings(context.session, context.question.recording, options);
    ClaimOrder order;
    order.verdicts = read_verdicts(options);
    order.from = options.number("from").value_or(0);
    order.limit = read_limit(options, default_claims);
    const Scope scope = read_scope(options);
    const bool wants_everything = options.flag("everything");
    options.finish();
    for (const Claim &claim : claims.claims)
        order.texts.push_back(describe(claim, &context.database));

    // Others can ask while something is compared, and detach the recordings.
    Value start = start_answer(*attachments.front());
    std::vector<RecordedChecks> recordings;
    std::vector<Filter> filters;
    Value numbers = Value::list();
    for (const Attachment *const attachment : attachments)
    {
        RecordedChecks &entry = recordings.emplace_back();
        entry.recording = attachment->loaded;
        entry.number = attachment->number;
        numbers.push(Value::number(attachment->number));
        Filter &filter = filters.emplace_back();
        scope.apply(filter);
        if (!wants_everything)
            attachment->scope.apply(filter);
    }
    start.set("recordings", std::move(numbers));
    start.set("claims_complete", Value::boolean(collection.is_complete));
    StateReport report;
    context.run(
        [&](Progress *progress)
        {
            for (size_t at = 0; at < recordings.size(); ++at)
            {
                check_filter(recordings[at].recording->store(), filters[at], progress);
                recordings[at].checks =
                    check_claims(*recordings[at].recording, filters[at], claims.claims, progress);
            }
            report = describe_checks(claims, recordings, order, progress);
        });
    return finish_answer(std::move(start), std::move(report));
}
} // namespace chernobog::trace
