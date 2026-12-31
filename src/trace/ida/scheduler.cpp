#include "scheduler.hpp"
#include "conclusions.hpp"
#include "database.hpp"
#include "desk.hpp"
#include "../../common/warn_off.h"
#include <funcs.hpp>
#include <ida.hpp>
#include <kernwin.hpp>
#include "../../common/warn_on.h"
#include <chrono>

namespace chernobog::trace::ida::scheduler
{
namespace
{
constexpr const char *mode_variable = "CHERNOBOG_TRACE_PRIORITY",
                     *deterministic_variable = "CHERNOBOG_TRACE_PRIORITY_DETERMINISTIC";
// A better order is not worth more time than this. An order that must not depend on the speed
// of the computer has no limit.
constexpr std::chrono::milliseconds patience(250);

std::string read_variable(const char *name)
{
    qstring value;
    return qgetenv(name, &value) ? std::string(value.c_str()) : std::string();
}

class ProcessPriorities : public Priorities
{
  public:
    PrioritySettings settings() const override
    {
        const std::string deterministic = read_variable(deterministic_variable);
        return {find_priority_mode(read_variable(mode_variable)).value_or(PriorityMode::off),
                !deterministic.empty() && deterministic != "0"};
    }
    void choose(const PrioritySettings &settings) override
    {
        if (!qsetenv(mode_variable, name_of(settings.mode)) ||
            !qsetenv(deterministic_variable, settings.is_deterministic ? "1" : "0"))
            throw std::runtime_error("the options cannot be changed");
    }
};

std::map<int64_t, ProcessPriorities> &databases()
{
    static std::map<int64_t, ProcessPriorities> all;
    return all;
}

struct Claims
{
    std::vector<Claim> claims;
    // What each of them says.
    std::vector<std::string> texts;
};
Claims read_claims(ea_t function, bool is_deterministic, DatabaseReader &database)
{
    Claims result;
    // What the decompiler has found before depends on what was decompiled.
    ClaimCollection found = conclusions::find({uint64_t(function)}, !is_deterministic);
    for (Claim &claim : found.claims)
        if (is_quick(claim))
        {
            result.texts.push_back(describe(claim, &database));
            result.claims.push_back(std::move(claim));
        }
    return result;
}

SiteOrder make_order(const PrioritySettings &settings, func_t *function,
                     std::vector<std::string> &omitted)
{
    std::vector<NumberedRecording> recordings = find_recordings(settings.is_deterministic, omitted);
    if (recordings.empty())
        return {};
    CurrentDatabase database;
    const DatabaseFunction place = describe_function(function);
    Claims claims;
    if (settings.mode == PriorityMode::disagreements)
        claims = read_claims(function->start_ea, settings.is_deterministic, database);
    PriorityEvidence evidence;
    const auto work = [&](Progress *progress)
    {
        evidence = find_evidence(settings.mode, std::move(recordings), place.areas, claims.claims,
                                 claims.texts, progress);
    };
    run_beside(work, settings.is_deterministic
                         ? std::nullopt
                         : std::optional<std::chrono::milliseconds>(patience));
    CodeComparer comparer(database);
    return SiteOrder(evidence, comparer);
}

std::shared_ptr<Schedule> make_schedule(const PrioritySettings &settings, func_t *function)
{
    SiteOrder order;
    std::vector<std::string> omitted;
    try
    {
        order = make_order(settings, function, omitted);
    }
    catch (const Cancelled &)
    {
        omitted.emplace_back("the recordings needed too much time, or were cancelled");
    }
    catch (const std::exception &error)
    {
        omitted.emplace_back(error.what());
    }
    return std::make_shared<Schedule>(settings, std::move(order), std::move(omitted));
}
} // namespace

Priorities &current() { return databases()[int64_t(get_dbctx_id())]; }

std::shared_ptr<Schedule> begin(ea_t address) noexcept
{
    try
    {
        if (!is_main_thread())
            return nullptr;
        Priorities &priorities = current();
        const PrioritySettings settings = priorities.settings();
        func_t *const function = get_func(address);
        std::shared_ptr<Schedule> schedule;
        if (settings.mode != PriorityMode::off && function != nullptr)
            schedule = make_schedule(settings, function);
        priorities.begin(uint64_t(address), schedule);
        return schedule;
    }
    catch (const std::exception &)
    {
        return nullptr;
    }
}

void forget(ea_t function) noexcept
{
    try
    {
        current().begin(uint64_t(function), nullptr);
    }
    catch (const std::exception &)
    {
    }
}

void forget_all() noexcept
{
    try
    {
        current().forget();
    }
    catch (const std::exception &)
    {
    }
}

void remove_database(int64_t database) { databases().erase(database); }
} // namespace chernobog::trace::ida::scheduler
