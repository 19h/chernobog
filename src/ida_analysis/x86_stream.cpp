#include "x86_stream.hpp"
#include "x86_analysis.hpp"
#include "../common/warn_off.h"
#include <hexrays.hpp>
#include <fixup.hpp>
#include <entry.hpp>
#include <intel.hpp>
#include <segment.hpp>
#include <xref.hpp>
#include "../common/warn_on.h"
#include "../deobf/handlers/mba_smt_generated.hpp"

#include <chrono>
#include <deque>
#include <set>
#include <sstream>

namespace chernobog::ida_analysis
{
namespace
{
using namespace x86_stream;
using View = StreamInspection;

std::string hex(ea_t x)
{
    std::ostringstream result;
    result << "0x" << std::hex << x;
    return result.str();
}

std::string bytes_at(ea_t start, ea_t end)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (ea_t ea = start; ea < end; ++ea)
    {
        const auto value = get_byte(ea);
        result += digits[value >> 4];
        result += digits[value & 15];
    }
    return result;
}

struct Node
{
    insn_t ins;
    std::optional<Condition> condition;
    std::vector<ea_t> successors;
    std::optional<bool> decision;
    bool frontier = false;
    bool external = false;
    size_t index = 0;
    ea_t next() const { return ins.ea + ins.size; }
};

// A virtual edge node carries its condition to only that successor. In
// particular, the transfer for the Jcc itself cannot refine BOTH arms.
struct Step
{
    const Node *node;
    std::optional<bool> taken;
};

struct Inventory
{
    func_t *owner;
    const segment_t *segment;
    std::vector<range_t> chunks;
    std::vector<std::string> original_bytes;
    std::map<ea_t, Node> code;
    std::vector<FlowNode> graph;
    std::vector<Step> steps;
    bool foreign = false;
    bool incomplete = false;
    std::set<ea_t> external;
    View view;
    static constexpr size_t slice_limit = 32;

    explicit Inventory(func_t *fn) : owner(fn), segment(getseg(fn->start_ea))
    {
        view.root = fn->start_ea;
    }

    bool refuse(const char *why, bool truncated = false)
    {
        view.reason = why;
        view.truncated = truncated;
        view.records.clear();
        view.conflicts.clear();
        view.nodes.clear();
        view.repairs.clear();
        return false;
    }

    bool snapshot()
    {
        if (!segment || segment->bitness != 2 || segment->type == SEG_XTRN ||
            !(segment->perm & SEGPERM_EXEC))
            return refuse("not_executable_amd64");
        size_t total = 0;
        func_tail_iterator_t it(owner);
        for (bool valid = it.main(); valid; valid = it.next())
        {
            const auto &c = it.chunk();
            if (chunks.size() >= 128 || c.end_ea <= c.start_ea ||
                c.size() > View::byte_limit - total)
                return refuse("chunk_or_byte_limit", true);
            const auto *chunk = get_fchunk(c.start_ea);
            if (!chunk || getseg(c.start_ea) != segment || c.end_ea > segment->end_ea ||
                ((chunk->flags & FUNC_TAIL) &&
                 (chunk->refqty != 1 || chunk->owner != owner->start_ea)))
                return refuse("shared_or_foreign_chunk");
            chunks.emplace_back(c.start_ea, c.end_ea);
            total += c.size();
            for (ea_t ea = c.start_ea; ea < c.end_ea; ++ea)
                if (!is_loaded(ea))
                    return refuse("unloaded_byte");
            original_bytes.push_back(bytes_at(c.start_ea, c.end_ea));
        }
        return !chunks.empty() || refuse("missing_chunks");
    }

    bool inside(ea_t ea, unsigned size = 1) const
    {
        for (const auto &range : chunks)
            if (range.contains(ea) && size <= range.end_ea - ea)
                return true;
        return false;
    }

    bool decode()
    {
        std::deque<ea_t> queue{owner->start_ea};
        std::set<ea_t> seen;
        while (!queue.empty())
        {
            const auto ea = queue.front();
            queue.pop_front();
            if (!seen.insert(ea).second)
                continue;
            if (seen.size() > View::node_limit || user_cancelled())
                return refuse(seen.size() > View::node_limit ? "node_limit" : "cancelled", true);
            Node n;
            auto &ins = n.ins;
            if (!inside(ea) || decode_insn(&ins, ea) <= 0 || ins.is_macro() || ins.ea != ea ||
                !ins.size || ins.size > 15 || !mode64(ins) || !inside(ea, ins.size))
            {
                view.edges.push_back({{"source", hex(ea)},
                                      {"target", hex(ea)},
                                      {"kind", "frontier"},
                                      {"reason", "invalid_or_outside"}});
                if (ea == owner->start_ea)
                    return refuse("invalid_root");
                continue;
            }
            const auto add = [&](ea_t target, const char *kind, const char *reason = "")
            {
                view.edges.push_back({{"source", hex(ea)},
                                      {"target", hex(target)},
                                      {"kind", kind},
                                      {"reason", reason}});
                if (!*reason)
                {
                    n.successors.push_back(target);
                    queue.push_back(target);
                }
            };
            const auto type = ins.itype;
            const auto cond = x86_condition(type);
            const bool branch = cond && cond->use == X86ConditionUse::branch;
            const bool jump = type == NN_jmp;
            const auto features = ins.get_canon_feature(PH);
            if ((branch || jump) && ins.Op1.type == o_near && x86_condition_prefix_supported(ins))
            {
                add(to_ea(ins.cs, ins.Op1.addr), branch ? "taken" : "jump");
                if (branch)
                {
                    n.condition = cond->condition;
                    add(n.next(), "fallthrough");
                }
            }
            else if (type == NN_retn)
                add(BADADDR, "frontier", "return");
            else if (is_call_insn(ins) && type != NN_callfi && ins.Op1.type != o_far)
            {
                const ea_t target = ins.Op1.type == o_near ? to_ea(ins.cs, ins.Op1.addr) : BADADDR;
                add(target, "frontier", "call_not_followed");
                if (inside(target))
                    external.insert(target);
                add(n.next(), "call_return");
            }
            else if (branch || jump || (features & (CF_CALL | CF_JUMP | CF_STOP)) ||
                     ins.Op1.type == o_near || ins.Op1.type == o_far || is_ret_insn(ins) ||
                     type == NN_int || type == NN_int3 || type == NN_into || type == NN_iret ||
                     type == NN_syscall || type == NN_sysenter || type == NN_sysexit ||
                     type == NN_sysret || type == NN_xbegin || type == NN_xabort ||
                     type == NN_hlt || type == NN_ud2)
            {
                add(BADADDR, "frontier", "unknown_transfer");
                n.frontier = true;
            }
            else
                add(n.next(), "fallthrough");
            if (view.edges.size() > View::edge_limit)
                return refuse("edge_limit", true);
            code.emplace(ea, std::move(n));
        }
        return true;
    }

    bool incoming()
    {
        const auto entries = get_entry_qty();
        if (entries > 32768)
            return refuse("entry_limit", true);
        for (size_t i = 0; i < entries; ++i)
        {
            const ea_t ea = get_entry(get_entry_ordinal(i));
            if (ea != owner->start_ea && inside(ea))
                external.insert(ea);
        }
        size_t count = 0;
        for (const auto &range : chunks)
        {
            for (ea_t ea = range.start_ea; ea < range.end_ea; ++ea)
            {
                if ((ea & 255) == 0 && user_cancelled())
                    return refuse("cancelled", true);
                if (ea != owner->start_ea && has_user_name(get_flags(ea)))
                    external.insert(ea);
                xrefblk_t ref;
                size_t local = 0;
                for (bool more = ref.first_to(ea, XREF_ALL); more; more = ref.next_to())
                {
                    if (++count > 32768 || ++local > 256)
                        return refuse("xref_limit", true);
                    const auto from = code.find(ref.from);
                    const auto type = ref.type & XREF_MASK;
                    if (from != code.end() && ref.iscode && !ref.user &&
                        (type == fl_F || type == fl_JN))
                    {
                        const auto &succ = from->second.successors;
                        if (std::find(succ.begin(), succ.end(), ea) != succ.end())
                            continue;
                    }
                    if (ea != owner->start_ea)
                        external.insert(ea);
                }
            }
        }
        for (ea_t ea : external)
        {
            auto it = code.find(ea);
            if (it == code.end())
                foreign = true;
            else
                it->second.external = true;
        }
        return true;
    }

    void build_graph()
    {
        for (auto &[ea, n] : code)
        {
            n.index = steps.size();
            steps.push_back({&n, {}});
            graph.push_back({{}, n.external || ea == owner->start_ea});
        }
        for (auto &[ea, n] : code)
        {
            for (size_t j = 0; j < n.successors.size(); ++j)
            {
                const auto it = code.find(n.successors[j]);
                if (it == code.end())
                    continue;
                size_t pred = n.index;
                if (n.condition)
                {
                    pred = steps.size();
                    graph.push_back({{n.index}, false});
                    steps.push_back({&n, j == 0});
                }
                graph[it->second.index].predecessors.push_back(pred);
            }
        }
    }

    // Solve the unfiltered graph. No choice made for a competing decode is
    // an input to this calculation. A cut predecessor contributes unknown.
    std::optional<bool> prove(const Node &query, std::string *support = nullptr) const
    {
        const auto slice = backward_flow_slice(graph, query.index, slice_limit);
        if (!slice)
            return {};
        if (support)
            for (size_t j : slice->original_indices)
                if (!steps[j].taken)
                {
                    if (!support->empty())
                        *support += ';';
                    *support += hex(steps[j].node->ins.ea);
                }
        const auto solve = [&](size_t k, const Alternatives &input)
        {
            const auto &step = steps[slice->original_indices[k]];
            return input.apply(
                [&](Context s)
                {
                    if (step.taken)
                        s.constrain(*step.node->condition, *step.taken);
                    else
                        step_x86_context(s, step.node->ins);
                    return s;
                });
        };
        const auto inputs =
            bounded_reachable_dataflow<Alternatives>(slice->graph, slice_limit, 64, solve);
        if (!inputs || !(*inputs)[slice->query])
            return {};
        return outcome(*(*inputs)[slice->query], *query.condition);
    }

    // First follow a positive chain from the real entry until the first
    // unresolved branch. Then admit all other entries and both arms of every
    // branch outside that chain, even if a conditional fact was computed there.
    std::set<ea_t> reach(const std::set<ea_t> *witness = nullptr)
    {
        std::set<ea_t> visited;
        std::vector<ea_t> todo{owner->start_ea};
        if (witness)
            todo.insert(todo.end(), external.begin(), external.end());
        while (!todo.empty())
        {
            const auto ea = todo.back();
            todo.pop_back();
            if (!visited.insert(ea).second)
                continue;
            const auto it = code.find(ea);
            if (it == code.end() || it->second.frontier)
            {
                incomplete = true;
                continue;
            }
            const auto &n = it->second;
            // Inventory a normal continuation but do not assume an unexplored
            // callee cannot enter a displaced instruction.
            if (is_call_insn(n.ins))
                incomplete = true;
            if (n.decision && (!witness || witness->count(ea)))
                todo.push_back(n.successors[*n.decision ? 0 : 1]);
            else if (witness || (!n.condition && !is_call_insn(n.ins)))
                todo.insert(todo.end(), n.successors.begin(), n.successors.end());
        }
        return visited;
    }

    // Narrow certificate: taken short skip into an old item, followed by a
    // unique, linear stream that rejoins an unchanged instruction boundary.
    // Reject a live entry anywhere in the removed span, not just at its head.
    const char *repair(const Node &n, const std::set<ea_t> &possible, const std::set<ea_t> &forced)
    {
        const ea_t branch = n.ins.ea, start = n.next(), target = n.successors.front();
        if (target <= start || target - start >= 15 || !is_tail(get_flags(target)) ||
            get_item_head(target) != start)
            return "not_interior_skip";
        if (!forced.count(branch) || !forced.count(target))
            return "unproved_entry";
        if (foreign || incomplete)
            return "incomplete_control_flow";
        if (n.decision != true || possible.count(start))
            return "competing_entry";
        if (chunks.size() != 1 || get_item_head(branch) != branch ||
            get_item_end(branch) != start || !is_code(get_flags(branch)) ||
            !is_code(get_flags(start)))
            return "ambiguous_boundary";
        ea_t end = target;
        std::set<ea_t> heads;
        do
        {
            const auto it = code.find(end);
            if (it == code.end() || !forced.count(end) || it->second.frontier ||
                it->second.successors.size() != 1 ||
                it->second.successors.front() != it->second.next() ||
                is_call_insn(it->second.ins) || it->second.ins.itype == NN_jmp)
                return "nonlinear_or_open";
            heads.insert(end);
            end = it->second.next();
            if (end - start > 64 || !inside(end))
                return "no_bounded_join";
        } while (is_tail(get_flags(end)));
        if (!is_code(get_flags(end)) || !is_head(get_flags(end)) || !code.count(end) ||
            code.at(end).next() != get_item_end(end))
            return "no_unchanged_join";
        for (auto it = code.lower_bound(start > 14 ? start - 14 : 0);
             it != code.end() && it->first < end; ++it)
            if (it->second.next() > start && !heads.count(it->first) && possible.count(it->first))
                return "live_overlap";
        bool has_jump = false, has_flow = false;
        for (ea_t ea = start; ea < end; ++ea)
        {
            const auto flags = get_flags(ea);
            if (get_func(ea) != owner || !is_code(get_flags(get_item_head(ea))) || is_userti(ea) ||
                is_notcode(ea) || has_name(flags) || has_cmt(flags) || has_extra_cmts(flags) ||
                has_ti(ea) || has_ti0(ea) || has_ti1(ea) || is_usersp(ea) || is_hidden_item(ea) ||
                is_colored_item(ea) || exists_fixup(ea) || is_manual_insn(ea) || external.count(ea))
                return "protected_item";
            if (is_head(flags))
            {
                tinfo_t type;
                if (get_tinfo(&type, ea))
                    return "typed_item";
                for (int i = 0; i < UA_MAXOP; ++i)
                    if (is_forced_operand(ea, i) || is_defarg(flags, i))
                        return "protected_operand";
            }
            xrefblk_t ref;
            for (bool more = ref.first_to(ea, XREF_ALL); more; more = ref.next_to())
            {
                if (ref.user || !ref.iscode)
                    return "protected_reference";
                if (ref.from == branch && ea == start && ref.type == fl_F)
                    has_flow = true;
                else if (ref.from == branch && ea == target && ref.type == fl_JN)
                    has_jump = true;
                else if (ref.from < start || ref.from >= end || ref.type != fl_F)
                    return "protected_reference";
            }
            for (bool more = ref.first_from(ea, XREF_ALL); more; more = ref.next_from())
                if (ref.user || !ref.iscode || ref.type != fl_F || ref.to != get_item_end(ea))
                    return "protected_reference";
        }
        if (!has_jump || !has_flow)
            return "missing_reference";
        view.repairs.push_back({{"branch", hex(branch)},
                                {"start", hex(start)},
                                {"target", hex(target)},
                                {"end", hex(end)},
                                {"bytes", bytes_at(start, end)}});
        return "certified";
    }

    bool report()
    {
        size_t queries = 0;
        const bool vol = mba_smt::has_volatile_inputs(owner->start_ea);
        std::map<ea_t, std::string> supports;
        for (auto &[ea, n] : code)
            if (n.condition)
            {
                if (++queries > 512 || user_cancelled())
                    return refuse(queries > 512 ? "condition_limit" : "cancelled", true);
                if (!vol)
                    n.decision = prove(n, &supports[ea]);
            }
        auto forced = reach();
        auto possible = reach(&forced);
        std::map<ea_t, std::vector<ea_t>> occupying;
        std::vector<std::pair<ea_t, ea_t>> overlaps;
        bool contested = false;
        for (const auto &[ea, n] : code)
        {
            for (ea_t other : occupying[ea])
            {
                overlaps.emplace_back(other, ea);
                if (possible.count(ea) && possible.count(other) &&
                    (forced.count(ea) || forced.count(other)))
                    contested = true;
            }
            for (ea_t p = ea; p < n.next(); ++p)
                occupying[p].push_back(ea);
        }
        // Never let an ambiguous chain justify its own exclusion proof.
        if (contested || incomplete || foreign)
        {
            forced.clear();
            possible = reach(&forced);
        }
        std::set<ea_t> ambiguous;
        for (const auto &[first, second] : overlaps)
        {
            const bool open =
                incomplete || foreign || (possible.count(first) && possible.count(second));
            if (open)
            {
                ambiguous.insert(first);
                ambiguous.insert(second);
            }
            view.conflicts.push_back({{"first", hex(first)},
                                      {"second", hex(second)},
                                      {"status", open ? "OPEN" : "excluded_competitor"}});
        }
        for (const auto &[ea, n] : code)
        {
            if (user_cancelled())
                return refuse("cancelled", true);
            const ea_t head = get_item_head(ea);
            const char *item = !is_code(get_flags(head)) ? "noncode"
                               : head == ea              ? "head"
                                                         : "interior";
            view.nodes.push_back({{"site", hex(ea)},
                                  {"size", std::to_string(n.ins.size)},
                                  {"bytes", bytes_at(ea, n.next())},
                                  {"item", item},
                                  {"item_head", hex(head)},
                                  {"entry", n.external              ? "external"
                                            : ea == owner->start_ea ? "root"
                                                                    : "internal"},
                                  {"reach", forced.count(ea)          ? "forced"
                                            : possible.count(ea)      ? "possible"
                                            : (incomplete || foreign) ? "unknown"
                                                                      : "excluded"}});
            if (!n.condition)
                continue;
            const bool certain = n.decision && forced.count(ea);
            const char *reason = "undecided";
            if (vol)
                reason = "volatile_input";
            else if (n.decision)
            {
                if (incomplete || foreign)
                    reason = "incomplete_control_flow";
                else if (ambiguous.count(ea))
                    reason = "live_overlap";
                else if (!certain)
                    reason = "unproved_entry";
                else
                    reason = *n.decision ? repair(n, possible, forced) : "fallthrough";
            }
            view.records.push_back({{"site", hex(ea)},
                                    {"taken", hex(n.successors.front())},
                                    {"fallthrough", hex(n.next())},
                                    {"outcome", !n.decision   ? "unknown"
                                                : *n.decision ? "taken"
                                                              : "fallthrough"},
                                    {"status", !n.decision ? "OPEN"
                                               : certain   ? "proven"
                                                           : "conditional"},
                                    {"support", supports[ea]},
                                    {"reason", reason}});
        }
        if (get_func(view.root) != owner)
            return refuse("snapshot_changed");
        Inventory now(owner);
        if (!now.snapshot() || now.segment != segment || now.chunks != chunks ||
            now.original_bytes != original_bytes)
            return refuse("snapshot_changed");
        view.available = true;
        view.reason = incomplete || foreign ? "open_frontiers"
                      : ambiguous.empty()   ? "complete"
                                            : "open_overlaps";
        return true;
    }
};
// Only lower the two-block implication when both generated exits consume
// the original flags. This proof starts with arbitrary input at the first
// block. It cannot depend on the stream selected outside the two blocks.
bool negated_flag(const minsn_t *jump, mreg_t flag)
{
    const auto *neg = jump ? jump->prev : nullptr;
    return neg && jump->opcode == m_jcnd && !jump->iprops && jump->d.t == mop_v &&
           jump->r.t == mop_z && jump->l.t == mop_r && jump->l.size == 1 && !jump->l.oprops &&
           !jump->l.valnum && jump->l.r >= mr_first && !jump->d.oprops && !jump->d.valnum &&
           neg->opcode == m_lnot && !neg->iprops && neg->ea == jump->ea && !neg->l.oprops &&
           !neg->d.oprops && !neg->l.valnum && !neg->d.valnum && neg->l.is_reg(flag, 1) &&
           neg->d.is_reg(jump->l.r, 1) && neg->r.t == mop_z;
}

bool unique_predecessor(ea_t ea, ea_t from, cref_t kind)
{
    xrefblk_t ref;
    if (!ref.first_to(ea, XREF_ALL) || ref.user || !ref.iscode || ref.from != from ||
        ref.type != kind)
        return false;
    return !ref.next_to();
}

// Re-establish the implication on the generated operands as well. A native
// instruction at the same EA is not a certificate for a modified micro-op.
// A version is either a number (id 0), or a fresh value plus a displacement.
// Only identical, full register versions and one exact store can be reused.
bool generated_sign(const mblock_t &from, ea_t compare)
{
    using Version = std::pair<unsigned, uint64_t>;
    using Reg = std::pair<mreg_t, int>;
    std::map<Reg, Version> regs;
    unsigned next = 0;
    const auto fresh = [&] { return Version{++next, 0}; };
    const auto read = [&](const mop_t &op) -> Version
    {
        if (op.t == mop_n)
            return {0, op.nnn->value};
        if (op.t != mop_r)
            return fresh();
        return regs.emplace(Reg{op.r, op.size}, fresh()).first->second;
    };
    struct Cell
    {
        Version segment, offset, value;
        int size;
    };
    std::optional<Cell> memory;
    std::optional<std::pair<Version, Version>> cmp;
    std::optional<Version> difference;
    bool sign = false;
    for (auto *p = from.head; p && p != from.tail->prev; p = p->next)
    {
        if (!mba_smt::generated_explicit_effects(*p))
            return false;
        const auto &d = p->d;
        const auto a = read(p->l), b = read(p->r);
        if (p->opcode == m_stx)
        {
            if (p->r.size != 2 || d.size != 8 || p->l.size != 4)
                return false;
            memory = Cell{b, read(d), a, 4};
            continue;
        }
        auto value = fresh();
        if (p->opcode == m_mov && p->r.t == mop_z && d.size == p->l.size)
            value = a;
        else if (p->opcode == m_xdu && p->l.size == 4 && d.size == 8 && p->r.t == mop_z && !a.first)
            value = {0, uint32_t(a.second)};
        else if ((p->opcode == m_add || p->opcode == m_sub) && p->l.size == 8 && p->r.size == 8 &&
                 d.size == 8 && !b.first)
            value = {a.first, a.second + (p->opcode == m_add ? b.second : -b.second)};
        else if (p->opcode == m_ldx && p->l.size == 2 && p->r.size == 8 && memory &&
                 d.size == memory->size && a == memory->segment && b == memory->offset)
            value = memory->value;
        // MOV to a 32-bit register generates an explicit XDU. Preserve the
        // known low half for the register-register comparison that follows.
        for (auto it = regs.begin(); it != regs.end();)
        {
            const auto [r, size] = it->first;
            if (r < d.r + d.size && d.r < r + size)
                it = regs.erase(it);
            else
                ++it;
        }
        regs[{d.r, d.size}] = value;
        if (d.size == 8 && !value.first)
            regs[{d.r, 4}] = {0, uint32_t(value.second)};
        if (p->ea == compare && p->opcode == m_setb && d.is_reg(mr_cf, 1) && p->l.size == 4 &&
            p->r.size == 4 && !a.first && a.second <= INT32_MAX)
        {
            cmp = std::make_pair(a, b);
            difference.reset();
            sign = false;
        }
        else if (cmp && d.r == mr_cf)
            return false;
        else if (cmp && p->ea == compare && p->opcode == m_sub && d.size == 4 && p->l.size == 4 &&
                 p->r.size == 4 && *cmp == std::make_pair(a, b))
            difference = value;
        if (cmp && d.r <= mr_sf && d.r + d.size > mr_sf)
            sign = p->ea == compare && p->opcode == m_sets && d.is_reg(mr_sf, 1) &&
                   p->l.size == 4 && p->r.t == mop_z && difference && *difference == a;
    }
    return sign;
}

bool forced_sign(const mblock_t &from, const mblock_t &to)
{
    if (from.start >= from.end || to.start >= to.end || from.end - from.start > 192 ||
        to.end - to.start > 64 || from.end == to.start || from.tail->d.g != to.start ||
        !unique_predecessor(to.start, from.tail->ea, fl_JN))
        return false;
    // A previous generated projection can create an edge absent from the IDB.
    // Do not assume the native predecessor is the only generated entrance.
    if (to.start == to.mba->entry_ea)
        return false;
    for (int i = 0; i < to.mba->qty; ++i)
    {
        const auto *other = to.mba->get_mblock(i);
        if (other == &from || !other->tail)
            continue;
        const auto *tail = other->tail;
        const auto *target = tail->opcode == m_goto         ? &tail->l
                             : is_mcode_jcond(tail->opcode) ? &tail->d
                                                            : nullptr;
        if (tail->opcode == m_ijmp)
        {
            // Generated near returns still appear as POP, MOV CS, IJMP.
            insn_t ret;
            const auto *seg = tail->prev;
            const auto *pop = seg ? seg->prev : nullptr;
            if (!pop || pop->opcode != m_pop || seg->opcode != m_mov || pop->ea != tail->ea ||
                seg->ea != tail->ea || !seg->l.is_reg(reg2mreg(R_cs), 2) || tail->r.t != mop_r ||
                tail->d.t != mop_r || !seg->d.is_reg(tail->r.r, 2) ||
                !pop->d.is_reg(tail->d.r, 8) || decode_insn(&ret, tail->ea) <= 0 ||
                ret.itype != NN_retn || tail->ea + ret.size != other->end)
                return false;
            continue;
        }
        if (tail->opcode == m_jtbl ||
            (target && ((target->t == mop_b && target->b == to.serial) ||
                        (target->t == mop_v && target->g == to.start))) ||
            (other != &to && other->start == to.start) ||
            (other->end == to.start && tail->opcode != m_ret && tail->opcode != m_goto))
            return false;
    }
    Context state;
    ea_t cmp = BADADDR;
    for (const auto *b : {&from, &to})
    {
        if ((b->flags & (MBL_INLINED | MBL_EXTFRAME)) || b->tail->ea < b->start ||
            b->tail->ea >= b->end)
            return false;
        ea_t prev = BADADDR;
        const minsn_t *mc = b->head;
        size_t count = 0;
        for (auto ea = b->start; ea < b->end;)
        {
            insn_t ins;
            if (decode_insn(&ins, ea) <= 0 || !ins.size || ins.size > b->end - ea || !mode64(ins) ||
                !is_code(get_flags(ea)) || get_item_end(ea) != ea + ins.size || !mc ||
                mc->ea != ea || (prev != BADADDR && !unique_predecessor(ea, prev, fl_F)))
                return false;
            const auto *owner = get_func(ea);
            if (!owner || owner->start_ea != b->mba->entry_ea)
                return false;
            for (unsigned j = 1; j < ins.size; ++j)
            {
                xrefblk_t ref;
                if (ref.first_to(ea + j, XREF_ALL))
                    return false;
            }
            for (; mc && mc->ea == ea; mc = mc->next)
            {
                if (++count > 256 || mc->iprops ||
                    (mc != b->tail &&
                     (is_mcode_jcond(mc->opcode) || mc->opcode == m_goto || mc->opcode == m_ijmp ||
                      mc->opcode == m_ext || mc->opcode == m_call || mc->opcode == m_icall)))
                    return false;
                if (b == &to && mc != b->tail && mc != b->tail->prev &&
                    (!mba_smt::generated_explicit_effects(*mc) || mc->d.r < mr_first ||
                     (mc->opcode != m_mov && mc->opcode != m_xdu)))
                    return false;
            }
            if (ea == b->tail->ea)
            {
                auto cond = x86_condition(ins.itype);
                if (!cond || cond->use != X86ConditionUse::branch ||
                    !x86_condition_prefix_supported(ins) || ins.Op1.type != o_near ||
                    to_ea(ins.cs, ins.Op1.addr) != b->tail->d.g || mc || ea + ins.size != b->end)
                    return false;
                if (b == &from)
                {
                    if (cond->condition != Condition::above_equal || prev != cmp ||
                        cmp == BADADDR || !(state.flags & satisfying(Condition::above_equal)) ||
                        !generated_sign(from, cmp))
                        return false;
                    state.constrain(Condition::above_equal, true);
                }
                else
                    return cond->condition == Condition::not_sign &&
                           outcome(Alternatives(state), cond->condition) == true;
            }
            else
            {
                if ((ins.get_canon_feature(PH) & (CF_CALL | CF_JUMP | CF_STOP)) ||
                    ins.Op1.type == o_near ||
                    (b == &to && ins.itype != NN_mov && ins.itype != NN_nop))
                    return false;
                if (ins.itype == NN_cmp && ins.Op1.type == o_reg && ins.Op2.type == o_reg)
                    cmp = ea;
                step_x86_context(state, ins);
            }
            prev = ea;
            ea += ins.size;
        }
    }
    return false;
}
} // namespace

int simplify_stream_conditions(mba_t *mba)
{
    if (!mba || PH.id != PLFM_386 || !inf_is_64bit() || mba->is_snippet() || mba->qty > 1024 ||
        mba->maturity > MMAT_GENERATED)
        return 0;
    auto *budget = chernobog_generation_budget(mba);
    if (!budget || mba_smt::has_volatile_inputs(mba->entry_ea))
        return 0;
    const auto generation = budget->snapshot.generation;
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    const auto elapsed = [&]
    {
        return uint64_t(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count());
    };
    const auto current = [&]
    {
        return chernobog_generation_budget(mba) == budget &&
               budget->snapshot.generation == generation;
    };
    const auto active = [&]
    {
        return !user_cancelled() && current() &&
               budget->spent_ns + elapsed() < uint64_t(budget->limit_ms) * 1000000;
    };
    int changed = 0;
    std::map<ea_t, mblock_t *> incoming;
    for (int j = 0; j < mba->qty; ++j)
    {
        auto *b = mba->get_mblock(j);
        if (negated_flag(b->tail, mr_cf))
            if (!incoming.emplace(b->tail->d.g, b).second)
                incoming[b->tail->d.g] = nullptr;
    }
    for (int j = 0; j < mba->qty && !incoming.empty(); ++j)
    {
        auto *b = mba->get_mblock(j);
        if (!negated_flag(b->tail, mr_sf))
            continue;
        auto it = incoming.find(b->start);
        if (it == incoming.end() || !it->second)
            continue;
        if (!active())
            break;
        const auto token = budget->snapshot;
        if (!forced_sign(*it->second, *b))
            continue;
        if (!active() || budget->snapshot != token)
            break;
        b->tail->l.make_number(1, 1);
        b->mark_lists_dirty();
        mba->mark_chains_dirty();
        ++budget->snapshot.mutation_epoch;
        ++budget->handler_changes;
        ++changed;
    }
    if (current())
        budget->spent_ns += elapsed();
    return changed;
}

StreamInspection inspect_x86_stream(uint64_t root)
{
    func_t *fn = get_func(ea_t(root));
    if (!fn || fn->start_ea != root || !inf_is_64bit() || PH.id != PLFM_386)
    {
        StreamInspection view;
        view.root = root;
        view.reason = "not_owned_amd64_entry";
        return view;
    }
    Inventory inventory(fn);
    if (inventory.snapshot() && inventory.decode() && inventory.incoming())
    {
        inventory.build_graph();
        inventory.report();
    }
    return std::move(inventory.view);
}

} // namespace chernobog::ida_analysis
