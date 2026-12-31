#include "consensus.hpp"
#include <algorithm>

namespace chernobog::trace
{
const char *name_of(Standing standing)
{
    constexpr const char *names[] = {"unknown",  "observed", "consensus",
                                     "variable", "proven",   "contradicted"};
    return names[size_t(standing)];
}

const char *name_of(SharedFact::What what)
{
    constexpr const char *names[] = {"branch", "target", "argument", "result"};
    return names[size_t(what)];
}

Standing find_standing(const Agreement &agreement)
{
    if (agreement.applicable < 2)
        return agreement.applicable ? Standing::observed : Standing::unknown;
    return agreement.agreeing == agreement.applicable ? Standing::consensus : Standing::variable;
}

std::vector<SharedFact> find_shared_facts(const Comparison &comparison,
                                          const Prototypes &prototypes, Progress *progress)
{
    using What = SharedFact::What;
    std::vector<SharedFact> facts;
    std::string problem;
    // Recordings that lack one kind of fact can have others.
    const auto attempt = [&](const auto &find)
    {
        try
        {
            find();
        }
        catch (const UnavailableError &error)
        {
            if (problem.empty())
                problem = error.what();
        }
    };
    attempt(
        [&]
        {
            for (const ComparedCode &code : comparison.code(progress))
                if (Agreement agreement = code.agreement(); agreement.applicable)
                    facts.push_back(
                        {What::branch, code.address, 0, std::nullopt, std::move(agreement)});
        });
    attempt(
        [&]
        {
            for (const auto &[site, agreement] : comparison.calls(progress).targets)
                facts.push_back({What::target, site, 0, std::nullopt, agreement});
        });
    attempt(
        [&]
        {
            const auto arguments = comparison.arguments(prototypes, progress);
            for (const ComparedArgument &argument : *arguments)
            {
                const bool is_result = argument.number == ComparedArgument::result;
                facts.push_back({is_result ? What::result : What::argument, argument.function,
                                 is_result ? 0 : argument.number, argument.place,
                                 argument.values.agreement});
            }
        });
    if (facts.empty() && !problem.empty())
        throw UnavailableError(problem);
    std::stable_sort(facts.begin(), facts.end(), [](const SharedFact &one, const SharedFact &other)
                     { return one.address < other.address; });
    return facts;
}
} // namespace chernobog::trace
