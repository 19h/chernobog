#include "conclusions.hpp"
#include "database.hpp"
#include "instructions.hpp"
#include "scheduler.hpp"
#include "term_reader.hpp"
#include "../../ida_analysis/native_engine.hpp"
#include "../../common/warn_off.h"
#include <bytes.hpp>
#include <funcs.hpp>
#include <ida.hpp>
#include <idp.hpp>
#include <segment.hpp>
#include "../../common/warn_on.h"
#include <algorithm>
#include <exception>
#include <map>
#include <set>
#include <tuple>

namespace chernobog::trace::ida::conclusions
{
namespace
{
using What = Claim::Kind;
int own_changes = 0;

struct Database
{
    ClaimLedger ledger;
    const ida_analysis::NativeAnalysisEngine *engine = nullptr;
};
std::map<int64_t, Database> &databases()
{
    static std::map<int64_t, Database> all;
    return all;
}
Database &current_database() { return databases()[int64_t(get_dbctx_id())]; }
ClaimLedger &current() { return current_database().ledger; }

// The analysis goes on, whatever happens here.
template <class Work> void attempt(const Work &work) noexcept
{
    try
    {
        work();
    }
    catch (const std::exception &)
    {
    }
}

Claim make_claim(What kind, ea_t address, Claim::Basis basis, const char *source)
{
    Claim claim;
    claim.kind = kind;
    claim.basis = basis;
    claim.address = uint64_t(address);
    claim.source = source;
    if (kind != What::memory && kind != What::text)
        claim.code = CurrentDatabase().read(uint64_t(address), get_item_size(address));
    return claim;
}

// Whether an address is in the function itself, and not in one that was put into it.
bool is_own_code(const mba_t &mba, ea_t address)
{
    func_t *function = get_func(mba.entry_ea);
    return address != BADADDR && function != nullptr && func_contains(function, address);
}

// The only block that ends with an instruction of the address. Copies do not run every time
// that the instruction does.
const mblock_t *find_block(const mba_t &mba, ea_t tail)
{
    const mblock_t *found = nullptr;
    for (int number = 0; number < mba.qty; ++number)
    {
        const mblock_t *block = mba.get_mblock(number);
        if (block->tail == nullptr || block->tail->ea != tail)
            continue;
        if (found != nullptr)
            return nullptr;
        found = block;
    }
    return found != nullptr && (found->flags & MBL_INLINED) == 0 ? found : nullptr;
}

bool is_external(ea_t address)
{
    // It is somewhere else when the program runs.
    return !is_mapped(address) || segtype(address) == SEG_XTRN;
}

void add_goal(Claim &claim, ea_t address)
{
    claim.has_addresses = true;
    claim.values.push_back(uint64_t(address));
}

// Adds what is not in the ledger, because the database or the engine for native code has it.
class CodeClaims
{
  public:
    explicit CodeClaims(ClaimCollection &collection) : collection_(collection) {}

    void add_proofs(const std::vector<ida_analysis::NativeConclusion> &proofs)
    {
        for (const ida_analysis::NativeConclusion &proof : proofs)
        {
            const ea_t site = ea_t(proof.site);
            const std::optional<insn_t> instruction = decode(site);
            if (!instruction || (proof.target && is_external(ea_t(*proof.target))))
                continue;
            Claim claim = make_claim(proof.target ? What::flow : What::value, site,
                                     Claim::Basis::proof, "native proofs");
            if (proof.target)
            {
                add_goal(claim, ea_t(*proof.target));
                proven_.insert(site);
            }
            else
            {
                const op_t &result = instruction->ops[0];
                const std::string name = result.type == o_reg ? name_register(result.reg, 1) : "";
                if (result.type == o_reg && name.empty())
                    continue;
                claim.place = name.empty() ? "write" : name + ":after";
                claim.values.push_back(*proof.written);
            }
            claim.detail = proof.text;
            add(std::move(claim), get_func(site));
        }
    }

    // Where the instructions of a function go according to IDA, when they do not say that
    // themselves.
    void add_references(func_t *function)
    {
        if (function == nullptr)
            return;
        func_item_iterator_t items;
        for (bool has_item = items.set(function); has_item; has_item = items.next_code())
        {
            const std::optional<insn_t> instruction = decode(items.current());
            if (!instruction)
                continue;
            const std::vector<ea_t> goals = find_goals(*instruction);
            if (!goals.empty() && !proven_.count(instruction->ea) &&
                std::none_of(goals.begin(), goals.end(), is_external))
            {
                Claim claim = make_reference(What::flow, instruction->ea);
                for (const ea_t goal : goals)
                    add_goal(claim, goal);
                add(std::move(claim), function);
            }
            if (is_call_insn(*instruction) && !goes_on(*instruction))
                add(make_reference(What::no_return, instruction->ea), function);
        }
    }

  private:
    static Claim make_reference(What kind, ea_t address)
    {
        return make_claim(kind, address, Claim::Basis::analysis, "references");
    }

    static std::vector<ea_t> find_goals(const insn_t &instruction)
    {
        std::vector<ea_t> goals = find_targets(instruction);
        if (const std::optional<ea_t> target = read_conditional_target(instruction))
        {
            // It can go to two places, unless an analysis took one of them away. An analysis that
            // cuts off what is behind the jump can leave it without any reference.
            const ea_t next = instruction.ea + instruction.size;
            if (*target == next || !is_code(get_flags(next)) || !is_code(get_flags(*target)))
                return {};
            if (!goes_on(instruction))
                return {*target};
            const bool has_target = std::find(goals.begin(), goals.end(), *target) != goals.end();
            return has_target ? std::vector<ea_t>() : std::vector<ea_t>{next};
        }
        const optype_t operand = instruction.ops[0].type;
        const bool is_direct = operand == o_near || operand == o_far;
        const bool is_indirect =
            is_call_insn(instruction) ? !is_direct : is_indirect_jump_insn(instruction);
        return is_indirect ? goals : std::vector<ea_t>();
    }

    void add(Claim claim, const func_t *function)
    {
        // Nobody can read more of them.
        constexpr size_t most = size_t(1) << 18;
        if (collection_.claims.size() >= most)
        {
            collection_.is_complete = false;
            return;
        }
        if (function != nullptr)
            claim.function = uint64_t(function->start_ea);
        collection_.claims.push_back(std::move(claim));
    }

    ClaimCollection &collection_;
    // Instructions for which there is a better reason than the references.
    std::set<ea_t> proven_;
};
} // namespace

void begin(ea_t function)
{
    attempt([&] { current().begin(uint64_t(function)); });
}

void specialize(ea_t function)
{
    attempt([&] { current().specialize(uint64_t(function)); });
}

void add_decisions(const mba_t &mba, const std::vector<Decision> &decisions, const char *source)
{
    // Later, blocks that decide a condition can skip the jump that tests it. What is left of it
    // does not stand for all executions any more.
    if (mba.maturity > MMAT_CALLS)
        return;
    attempt(
        [&]
        {
            for (const Decision &decision : decisions)
            {
                const minsn_t *tail = mba.get_mblock(decision.block)->tail;
                if (!is_own_code(mba, tail->ea) || find_block(mba, tail->ea) == nullptr)
                    continue;
                const std::optional<insn_t> instruction = decode(tail->ea);
                const std::optional<ConditionalJump> jump =
                    instruction ? read_conditional_jump(*instruction) : std::nullopt;
                const ea_t goal = mba.get_mblock(decision.target)->start;
                if (!jump || (goal != jump->target && goal != jump->next))
                    continue;
                Claim claim = make_claim(What::flow, tail->ea, Claim::Basis::analysis, source);
                add_goal(claim, goal);
                current().add(uint64_t(mba.entry_ea), std::move(claim));
            }
        });
}

void add_targets(const mba_t &mba, ea_t site, const std::vector<ea_t> &targets, const char *source)
{
    if (targets.empty())
        return;
    attempt(
        [&]
        {
            const std::optional<insn_t> instruction = decode(site);
            if (!instruction || !is_own_code(mba, site) ||
                std::any_of(targets.begin(), targets.end(), is_external))
                return;
            const bool is_call = is_call_insn(*instruction);
            if (!is_call && !is_indirect_jump_insn(*instruction) && !is_ret_insn(*instruction))
                return;
            // The analyses also name the variable from which a call takes its target.
            if (!std::all_of(targets.begin(), targets.end(),
                             [](ea_t target) { return is_code(get_flags(target)); }))
                return;
            // A call is somewhere in a block.
            if (!is_call && find_block(mba, site) == nullptr)
                return;
            Claim claim = make_claim(What::flow, site, Claim::Basis::analysis, source);
            for (const ea_t target : targets)
                add_goal(claim, target);
            current().add(uint64_t(mba.entry_ea), std::move(claim));
        });
}

void add_memory(const mba_t &mba, ea_t use, ea_t address, uint64_t value, int size,
                const char *source)
{
    if (size <= 0 || size > 8)
        return;
    attempt(
        [&]
        {
            Claim claim = make_claim(What::memory, address, Claim::Basis::analysis, source);
            // The loader changes some of it.
            const DatabaseCode stored = CurrentDatabase().read(uint64_t(address), size_t(size));
            if (std::find(stored.is_fixed.begin(), stored.is_fixed.end(), true) !=
                stored.is_fixed.end())
                return;
            for (int at = 0; at < size; ++at)
                claim.bytes.push_back(uint8_t(value >> 8 * at));
            if (inf_is_be())
                std::reverse(claim.bytes.begin(), claim.bytes.end());
            if (use != BADADDR)
                claim.uses.push_back(uint64_t(use));
            current().add(uint64_t(mba.entry_ea), std::move(claim));
        });
}

void add_expression(const mblock_t &block, const minsn_t &changed, const char *source)
{
    // Afterwards, the microcode has other values in the registers than the program.
    if (block.mba->maturity > MMAT_LOCOPT || (block.flags & MBL_INLINED) != 0)
        return;
    attempt(
        [&]
        {
            std::optional<Claim> claim = read_term(block, changed);
            if (!claim || !is_own_code(*block.mba, ea_t(*claim->address)))
                return;
            claim->basis = Claim::Basis::proof;
            claim->source = source;
            current().add(uint64_t(block.mba->entry_ea), std::move(*claim));
        });
}

void add_text(ea_t function, ea_t address, const char *text, Claim::Basis basis, const char *source,
              bool is_lasting)
{
    attempt(
        [&]
        {
            Claim claim = make_claim(What::text, address, basis, source);
            claim.text = text;
            if (claim.text.empty() || is_external(address))
                return;
            if (is_lasting)
                current().add_lasting(uint64_t(function), std::move(claim));
            else
                current().add(uint64_t(function), std::move(claim));
        });
}

void read_flow(std::vector<Flow> &flows, ea_t function, ea_t site, const std::vector<ea_t> &targets,
               const char *source)
{
    attempt(
        [&]
        {
            Flow flow{function, make_claim(What::flow, site, Claim::Basis::analysis, source)};
            for (const ea_t target : targets)
                add_goal(flow.claim, target);
            flows.push_back(std::move(flow));
        });
}

void add_flows(std::vector<Flow> flows)
{
    attempt(
        [&]
        {
            for (Flow &flow : flows)
                current().add_lasting(uint64_t(flow.function), std::move(flow.claim));
        });
}

OwnChanges::OwnChanges() { ++own_changes; }
OwnChanges::~OwnChanges() { --own_changes; }

void on_database_event(int event, va_list arguments)
{
    switch (event)
    {
    case idb_event::byte_patched:
        if (own_changes)
        {
            const ea_t address = va_arg(arguments, ea_t);
            attempt([&] { current().forget({uint64_t(address), uint64_t(address)}); });
            return;
        }
        break;
    case idb_event::set_func_start:
    case idb_event::set_func_end:
    case idb_event::func_tail_appended:
    case idb_event::func_tail_deleted:
    case idb_event::deleting_func:
    {
        const func_t *function = va_arg(arguments, func_t *);
        if (function != nullptr)
            attempt(
                [&]
                {
                    const bool is_tail = (function->flags & FUNC_TAIL) != 0;
                    const ea_t owner = is_tail ? function->owner : function->start_ea;
                    conclusions::current().drop(uint64_t(owner));
                    scheduler::forget(owner);
                });
        return;
    }
    case idb_event::segm_moved:
    case idb_event::allsegs_moved:
        break;
    default:
        return;
    }
    forget_all();
}

void forget_all()
{
    attempt([] { current().clear(); });
    scheduler::forget_all();
}

void add_database(int64_t database, const ida_analysis::NativeAnalysisEngine &engine)
{
    attempt([&] { databases()[database].engine = &engine; });
}

void remove_database(int64_t database)
{
    databases().erase(database);
    scheduler::remove_database(database);
}

ClaimCollection find(const std::vector<uint64_t> &functions, bool with_decompiler)
{
    const Database &database = current_database();
    ClaimCollection result = with_decompiler ? database.ledger.find(functions) : ClaimCollection();
    CodeClaims code(result);
    if (database.engine != nullptr)
    {
        if (functions.empty())
            code.add_proofs(database.engine->conclusions(std::nullopt));
        for (const uint64_t address : functions)
            code.add_proofs(database.engine->conclusions(address));
    }
    for (const uint64_t address : functions)
        code.add_references(get_func(ea_t(address)));
    if (functions.empty())
        for (size_t number = 0; number < get_func_qty(); ++number)
            code.add_references(getn_func(number));
    // Those of the same instruction are together.
    std::stable_sort(
        result.claims.begin(), result.claims.end(), [](const Claim &one, const Claim &other)
        { return std::tie(one.function, one.address) < std::tie(other.function, other.address); });
    return result;
}

bool has(ea_t function) { return current().has(uint64_t(function)); }
} // namespace chernobog::trace::ida::conclusions
