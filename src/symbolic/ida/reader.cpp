#include "reader.hpp"
#include "common/quiet_microcode.hpp"
#include "constants.hpp"
#include "x86_rules.hpp"
#include "common/warn_off.h"
#include <bytes.hpp>
#include <fixup.hpp>
#include <funcs.hpp>
#include <gdl.hpp>
#include <ida.hpp>
#include <idp.hpp>
#include <intel.hpp>
#include <name.hpp>
#include <netnode.hpp>
#include <typeinf.hpp>
#include <xref.hpp>
#include "common/warn_on.h"
#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <unordered_set>

namespace chernobog::symbolic
{
namespace
{
using Microcode = std::unique_ptr<mba_t>;

// The largest function that Hex-Rays accepts has 64 KB, unless the user changes that.
constexpr uint32_t usual_part_size = 48 * 1024;

// Nothing when Hex-Rays does not accept the code. Throws when it would not accept any other
// code either.
Microcode generate(const decomp_ranges_t &ranges, std::string &problem)
{
    hexrays_failure_t failure;
    Microcode code(gen_microcode(
        ranges, &failure, nullptr,
        DECOMP_ALL_BLKS | DECOMP_NO_CACHE | DECOMP_NO_WAIT | DECOMP_GXREFS_NOUPD, MMAT_GENERATED));
    if (code)
        return code;
    problem = failure.desc().c_str();
    switch (failure.code)
    {
    case MERR_MEM:
    case MERR_BITNESS:
    case MERR_CANCELED:
    case MERR_LICENSE:
    case MERR_ONLY32:
    case MERR_ONLY64:
    case MERR_BUSY:
    case MERR_FARPTR:
    case MERR_BADARCH:
    case MERR_CLOUD:
        throw std::runtime_error(problem);
    default:
        return nullptr;
    }
}

std::string find_name(uint64_t address)
{
    qstring name;
    print_insn_mnem(&name, ea_t(address));
    return name.c_str();
}

bool is_call(mcode_t operation) { return operation == m_call || operation == m_icall; }

bool ends_block(mcode_t operation)
{
    return (operation >= m_jcnd && operation <= m_goto) || operation == m_ret;
}

// A machine instruction with everything that Hex-Rays made of it in one block.
struct Group
{
    enum class Source : uint8_t
    {
        microcode,
        // Hex-Rays leaves it out, and `rule` tells what it does.
        rule,
        nothing,
        unknown
    };
    ea_t address = BADADDR;
    uint32_t size = 0;
    insn_t instruction;
    bool is_decoded = false;
    std::vector<const minsn_t *> operations;
    Source source = Source::microcode;
    X86Rule rule;
};

// A block of the function before it is translated.
struct SourceBlock
{
    enum class Kind : uint8_t
    {
        code,
        // Hex-Rays adds these before and after the function.
        entry,
        end,
        // Something behind the function.
        outside
    };
    Kind kind = Kind::code;
    ea_t start = BADADDR, end = BADADDR;
    std::vector<Group> groups;
    // Hex-Rays makes some blocks for instructions that repeat themselves or have a condition.
    // They are always followed by another one.
    bool is_fake = false;
    // The block that execution enters when nothing jumps, if Hex-Rays says so.
    std::optional<uint32_t> next;
    // Where a jump leads that is a part of the last instruction. A rule does the rest of it.
    const mop_t *leads_to = nullptr;
    // It begins with the rest of an instruction.
    bool is_rest = false;
    // The number of the first block in the same microcode.
    uint32_t first = 0;
};

// Whether the program is always at the same addresses, so that a number can be one, too.
bool has_fixed_addresses()
{
    if (inf_get_filetype() == f_ELF)
    {
        // IDA keeps the header of the file.
        uint8_t header[64] = {};
        const netnode node("$ elfnode");
        return node != BADNODE && node.valobj(header, sizeof header) >= 18 &&
               header[16] == 2 /* ET_EXEC */ && header[17] == 0;
    }
    return get_first_fixup_ea() == BADADDR;
}

class Reader
{
  public:
    Reader(ea_t address, ReadNotes &notes, const ReadOptions &options)
        : notes_(notes), options_(options), registers_(RegisterMap::ask()),
          translator_(registers_, code_)
    {
        const func_t *const function = get_func(address);
        if (!function)
            throw std::runtime_error("there is no function at this address");
        start_ = function->start_ea;
        code_.name = get_name(start_).c_str();
        code_.start = start_;
        code_.address_bits = inf_is_64bit() ? 64 : 32;
        code_.is_fixed = is_fixed_;
        default_call_.free = registers_.list_free();
        default_call_.has_more_arguments = default_call_.has_unknown_result = true;
    }

    Code run()
    {
        const uint64 flags = get_func_flags(start_);
        try
        {
            find_sources();
        }
        catch (...)
        {
            set_func_flags(start_, flags);
            throw;
        }
        // Hex-Rays can decide that the function has no frame pointer.
        if (get_func_flags(start_) != flags)
            set_func_flags(start_, flags);

        // More blocks are added for jumps that leave the function, and for jumps that Hex-Rays
        // leaves out.
        for (size_t number = 0; number < sources_.size(); ++number)
            sources_[number].is_rest = is_rest(number);
        for (size_t number = 0; number < sources_.size(); ++number)
            leave_out_rest(number);
        code_.blocks.resize(sources_.size());
        for (size_t number = 0; number < sources_.size(); ++number)
        {
            const SourceBlock &block = sources_[number];
            if (block.kind == SourceBlock::Kind::code && block.start != BADADDR &&
                block.start != block.end && !block.is_rest)
                first_blocks_.emplace(block.start, uint32_t(number));
        }
        split_blocks();
        for (size_t number = 0; number < sources_.size(); ++number)
            read_block(uint32_t(number));
        tell_calls_about_x87();
        registers_.describe(code_, translator_.used());
        copy_constants(code_, is_fixed_);
        check_code(code_);
        return std::move(code_);
    }

  private:
    Microcode generate_for(const decomp_ranges_t &ranges)
    {
        const auto start = std::chrono::steady_clock::now();
        Microcode microcode = generate(ranges, notes_.reason);
        notes_.generating += std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - start);
        return microcode;
    }

    // Whether the block begins with the rest of an instruction of the block before it.
    bool is_rest(size_t number) const
    {
        if (number == 0 || sources_[number].first != sources_[number - 1].first)
            return false;
        const std::vector<Group> &before = sources_[number - 1].groups;
        const std::vector<Group> &groups = sources_[number].groups;
        return !before.empty() && !groups.empty() &&
               before.back().address == groups.front().address;
    }

    // The microcode of an instruction with a condition, such as CMOV, has a jump over a second
    // block. A rule does all of it in the first one. Execution then goes to where the jump
    // leads, and nothing goes to the second one.
    void leave_out_rest(size_t number)
    {
        SourceBlock &source = sources_[number];
        if (source.groups.empty() || source.groups.back().operations.empty())
            return;
        Group &group = source.groups.back();
        const minsn_t &jump = *group.operations.back();
        if (group.source != Group::Source::rule || group.rule.kind != X86Rule::Kind::plain ||
            !is_mcode_jcond(jump.opcode))
            return;
        source.leads_to = &jump.d;
        group.operations.pop_back();
        for (size_t rest = number + 1; rest < sources_.size() && sources_[rest].is_rest; ++rest)
            if (std::vector<Group> &groups = sources_[rest].groups;
                !groups.empty() && groups.front().address == group.address)
                groups.erase(groups.begin());
    }

    // The blocks of the function, from the whole of it when that is possible.
    void find_sources()
    {
        if (options_.part_size == 0 && !options_.without_microcode)
            if (Microcode whole = generate_for(decomp_ranges_t(start_)))
            {
                notes_.reason.clear();
                notes_.frame_start = whole->stkoff_vd2ida(0);
                add_blocks(std::move(whole));
                return;
            }
        const uint32_t size = options_.part_size ? options_.part_size : usual_part_size;
        const std::vector<range_t> pieces = find_pieces();
        for (size_t first = 0, end; first < pieces.size(); first = end)
        {
            for (end = first + 1; end < pieces.size(); ++end)
                if (pieces[end].start_ea != pieces[end - 1].end_ea ||
                    pieces[end].end_ea - pieces[first].start_ea > size)
                    break;
            read_part(pieces.data() + first, end - first);
        }
    }

    // The smallest parts of the function that Hex-Rays can translate. It gives a name to the
    // address where a part begins, so each of them begins with a name already.
    std::vector<range_t> find_pieces()
    {
        qflow_chart_t chart("", get_func(start_), BADADDR, BADADDR, FC_NOEXT);
        for (int number = 0; number < chart.nproper; ++number)
            if (const range_t &block = chart.blocks[number]; !block.empty())
                flow_.emplace(block.start_ea, block.end_ea);
        std::vector<range_t> pieces;
        for (const auto &[start, end] : flow_)
            if (!pieces.empty() && pieces.back().end_ea == start && !has_any_name(get_flags(start)))
                pieces.back().end_ea = end;
            else
                pieces.emplace_back(start, end);
        if (pieces.empty())
            throw std::runtime_error("the function has no instructions");
        return pieces;
    }

    // Pieces that follow each other. What Hex-Rays refuses becomes smaller, until only the piece
    // that is the reason has no microcode.
    void read_part(const range_t *pieces, size_t count)
    {
        const range_t whole(pieces[0].start_ea, pieces[count - 1].end_ea);
        Microcode microcode;
        if (!options_.without_microcode && has_any_name(get_flags(whole.start_ea)))
        {
            rangevec_t ranges;
            ranges.push_back(whole);
            microcode = generate_for(decomp_ranges_t(ranges));
            if (!microcode && count > 1)
            {
                read_part(pieces, count / 2);
                read_part(pieces + count / 2, count - count / 2);
                return;
            }
        }
        notes_.parts.push_back({whole.start_ea, whole.end_ea, microcode != nullptr});
        if (microcode)
            add_blocks(std::move(microcode));
        else
            add_blocks(whole);
    }

    void add_entry()
    {
        SourceBlock entry;
        entry.kind = SourceBlock::Kind::entry;
        sources_.push_back(std::move(entry));
    }

    void add_blocks(Microcode microcode)
    {
        const uint32_t first = uint32_t(sources_.size());
        for (int number = 0; number < microcode->qty; ++number)
        {
            const mblock_t &block = *microcode->get_mblock(number);
            const auto is_end = [](const mblock_t &other) { return !other.nextb && !other.head; };
            SourceBlock source;
            source.first = first;
            source.start = block.start;
            source.end = block.end;
            source.is_fake = (block.flags & MBL_FAKE) != 0;
            source.kind = number == 0              ? SourceBlock::Kind::entry
                          : is_end(block)          ? SourceBlock::Kind::end
                          : block.type == BLT_XTRN ? SourceBlock::Kind::outside
                                                   : SourceBlock::Kind::code;
            if (const mblock_t *const next = block.nextb; next && next->start != BADADDR)
                if (((block.flags | next->flags) & MBL_FAKE) != 0 ||
                    (next->start == block.end && !is_end(*next)))
                    source.next = first + uint32_t(next->serial);
            source.groups = find_groups(*microcode, block);
            sources_.push_back(std::move(source));
        }
        microcodes_.push_back(std::move(microcode));
    }

    // From the instructions alone.
    void add_blocks(const range_t &range)
    {
        if (sources_.empty())
            add_entry();
        for (const auto &[start, end] : flow_)
        {
            if (!range.contains(start))
                continue;
            SourceBlock source;
            source.start = start;
            source.end = end;
            for (ea_t address = start; address < end; address += source.groups.back().size)
                source.groups.push_back(decode(address));
            for (Group &group : source.groups)
                find_source(group);
            sources_.push_back(std::move(source));
        }
    }

    // What the database tells about the function that an instruction calls. Hex-Rays could
    // guess more, but it writes that into the database. `target` is BADADDR when the
    // instruction calculates it.
    CallFacts describe_call(const Group &group, ea_t target) const
    {
        CallFacts facts = default_call_;
        facts.returns = is_flow(get_flags(group.address + group.size));
        const op_t &operand = group.instruction.Op1;
        // The place with the address of the function is known at least.
        if (target == BADADDR && group.is_decoded && operand.type == o_mem)
            target = operand.addr;
        tinfo_t type;
        if (target != BADADDR)
            facts.name = get_name(target).c_str();
        if (!get_op_tinfo(&type, group.address, 0) &&
            (target == BADADDR || !get_tinfo(&type, target)))
            return facts;
        if (type.is_ptr())
            type = type.get_pointed_object();
        func_type_data_t function;
        if (!type.get_func_details(&function))
            return facts;
        for (const funcarg_t &argument : function)
        {
            const size_t size = argument.type.get_size();
            if (size == 0 || size > Number::most_bits / 8)
                return facts;
            facts.arguments.push_back({argument.argloc, uint32_t(size), argument.name.c_str()});
        }
        facts.has_more_arguments = function.is_vararg_cc();
        const size_t size = function.rettype.is_void() ? 0 : function.rettype.get_size();
        const auto add = [&](int number, size_t bytes)
        {
            if (const mreg_t micro = reg2mreg(number); micro != mr_none)
                facts.results.emplace_back(micro, uint32_t(bytes));
        };
        const size_t word = code_.address_bits / 8;
        if (function.retloc.is_reg1() && size != 0 && size <= 32)
            add(function.retloc.reg1(), size);
        else if (function.retloc.is_reg2() && size > word && size <= word * 2)
        {
            add(function.retloc.reg1(), word);
            add(function.retloc.reg2(), size - word);
        }
        facts.has_unknown_result = size != 0 && facts.results.empty();
        return facts;
    }

    // Every function may change x87 and MMX. Calls have that only when this function uses them,
    // too, because most never do.
    void tell_calls_about_x87()
    {
        const std::vector<Place> places = registers_.list_floating_unit(translator_.used());
        for (Call &call : code_.calls)
            if (call.kind == Call::Kind::function)
                for (const Place &place : places)
                    if (std::none_of(call.results.begin(), call.results.end(),
                                     [&](const Place &other) { return other.overlaps(place); }))
                        call.spoiled.push_back(place);
    }

    // Blocks.

    uint32_t add_block()
    {
        code_.blocks.emplace_back();
        return uint32_t(code_.blocks.size() - 1);
    }

    // Blocks begin where jumps that Hex-Rays leaves out lead, too.
    void split_blocks()
    {
        std::set<ea_t> targets;
        for (const SourceBlock &source : sources_)
            for (const Group &group : source.groups)
                if (group.source == Group::Source::rule &&
                    (group.rule.kind == X86Rule::Kind::jump ||
                     group.rule.kind == X86Rule::Kind::branch) &&
                    first_blocks_.count(group.rule.target) == 0)
                    targets.insert(group.rule.target);
        // A jump from another part can go anywhere.
        for (const auto &[start, end] : flow_)
            if (first_blocks_.count(start) == 0)
                targets.insert(start);
        if (targets.empty())
            return;
        for (const SourceBlock &source : sources_)
            for (size_t at = 1; at < source.groups.size(); ++at)
                if (const ea_t address = source.groups[at].address; targets.erase(address) != 0)
                    splits_[address] = first_blocks_[address] = add_block();
    }

    // The block that gets the next steps.
    void open_block(uint32_t number)
    {
        block_ = Block();
        number_ = number;
        translator_.begin_block(block_);
    }
    void close_block(Block::End end, uint32_t value, const std::vector<uint32_t> &targets)
    {
        block_.end = end;
        block_.value = value;
        for (uint32_t target : targets)
            block_.targets.push_back({target, {}});
        code_.blocks[number_] = std::move(block_);
    }
    void go(uint32_t target) { close_block(Block::End::go, Step::none, {target}); }
    void stop() { close_block(Block::End::stop, Step::none, {}); }

    // The block at an address, or a new one that leaves the function.
    uint32_t find_block(ea_t address)
    {
        if (const auto found = first_blocks_.find(address); found != first_blocks_.end())
            return found->second;
        if (const auto found = exits_.find(address); found != exits_.end())
            return found->second;
        const uint32_t number = add_block();
        Block block;
        Builder builder(code_, block);
        block.value = builder.address(address);
        block.end = Block::End::computed;
        code_.blocks[number] = std::move(block);
        exits_[address] = number;
        return number;
    }

    // The target of a micro instruction.
    uint32_t find_block(const SourceBlock &source, const mop_t &target)
    {
        if (target.t == mop_b)
            return source.first + uint32_t(target.b);
        if (target.t == mop_v)
            return find_block(target.g);
        return add_unknown_target();
    }

    // A block that goes to an address that nobody tells.
    uint32_t add_unknown_target()
    {
        const uint32_t number = add_block();
        Block block;
        Builder builder(code_, block);
        block.value = builder.outside(code_.address_bits, "target of a jump", {});
        block.end = Block::End::computed;
        code_.blocks[number] = std::move(block);
        return number;
    }

    void read_block(uint32_t number)
    {
        const SourceBlock &source = sources_[number];
        open_block(number);
        switch (source.kind)
        {
        case SourceBlock::Kind::entry:
            // Later parts have one, too, and nothing goes there.
            if (number == 0)
                go(find_block(start_));
            else
                stop();
            return;
        case SourceBlock::Kind::end:
            stop();
            return;
        case SourceBlock::Kind::outside:
            // Execution goes on behind the function.
            close_block(Block::End::computed, translator_.builder().address(source.start), {});
            return;
        case SourceBlock::Kind::code:
            break;
        }
        const std::vector<Group> &groups = source.groups;
        const minsn_t *jump = nullptr;
        if (!groups.empty() && !groups.back().operations.empty() &&
            ends_block(groups.back().operations.back()->opcode))
            jump = groups.back().operations.back();

        // The value for a table can be lost in instructions that Hex-Rays leaves out of the
        // function, because the table stands for them.
        size_t table_group = groups.size();
        uint32_t table_value = Step::none;
        if (jump && jump->opcode == m_jtbl)
            table_group = find_table_group(groups, jump->l);

        for (size_t at = 0; at < groups.size(); ++at)
        {
            const Group &group = groups[at];
            const auto split = splits_.find(group.address);
            if (at != 0 && split != splits_.end())
            {
                go(split->second);
                open_block(split->second);
                table_value = Step::none;
            }
            translator_.begin_instruction(describe(group));
            if (at == table_group)
                table_value = translator_.read(jump->l);
            const bool is_last = at + 1 == groups.size();
            if (group.source == Group::Source::rule && group.rule.kind != X86Rule::Kind::plain)
            {
                follow_rule(group, is_last ? find_next(source) : add_block(), !is_last);
                if (is_last)
                    return;
                continue;
            }
            translate(group, jump);
            translator_.end_instruction();
        }
        finish(source, groups, jump, table_value);
    }

    // A jump or a call without microcode. The block `next` follows it.
    void follow_rule(const Group &group, uint32_t next, bool opens_next)
    {
        const ea_t target = group.rule.target;
        switch (group.rule.kind)
        {
        case X86Rule::Kind::computed_jump:
        case X86Rule::Kind::leave:
        {
            const uint32_t value = find_x86_target(translator_, group.instruction);
            translator_.end_instruction();
            close_block(Block::End::computed, value, find_known_targets(group.address));
            break;
        }
        case X86Rule::Kind::jump:
            go(find_block(target));
            break;
        case X86Rule::Kind::branch:
        {
            const uint32_t condition = find_x86_condition(translator_, group.instruction);
            close_block(Block::End::branch, condition, {find_block(target), next});
            break;
        }
        default:
        {
            const CallFacts facts = describe_call(group, target);
            const uint32_t value = group.rule.kind == X86Rule::Kind::computed_call
                                       ? find_x86_target(translator_, group.instruction)
                                       : translator_.builder().address(target);
            translator_.call(value, facts);
            if (facts.returns)
                go(next);
            else
                stop();
            break;
        }
        }
        if (opens_next)
            open_block(next);
    }

    void finish(const SourceBlock &source, const std::vector<Group> &groups, const minsn_t *jump,
                uint32_t table_value)
    {
        if (source.leads_to)
        {
            go(find_block(source, *source.leads_to));
            return;
        }
        if (!jump)
        {
            if (!groups.empty() && groups.back().source == Group::Source::unknown &&
                finish_unknown(source, groups.back()))
                return;
            if (goes_on(source, groups))
                go(find_next(source));
            else
                stop();
            return;
        }
        switch (jump->opcode)
        {
        case m_goto:
            go(find_block(source, jump->l));
            return;
        case m_ijmp:
        {
            const uint32_t target = translator_.find_target(*jump);
            close_block(Block::End::computed, target, find_known_targets(groups.back().address));
            return;
        }
        case m_ret:
            close_block(Block::End::computed,
                        translator_.builder().outside(code_.address_bits, "return address", {}),
                        {});
            return;
        case m_jtbl:
            read_table(source, *jump, table_value);
            return;
        default:
        {
            const uint32_t condition = translator_.find_condition(*jump);
            close_block(Block::End::branch, condition,
                        {find_block(source, jump->d), find_next(source)});
            return;
        }
        }
    }

    // The end of a block with an instruction that has neither microcode nor a rule. It can be a
    // jump, and IDA knows where it goes. Returns false when it is none.
    bool finish_unknown(const SourceBlock &source, const Group &last)
    {
        Builder &b = translator_.builder();
        if (is_ret_insn(last.instruction))
        {
            close_block(Block::End::computed, b.outside(code_.address_bits, "return address", {}),
                        {});
            return true;
        }
        std::set<ea_t> targets;
        xrefblk_t reference;
        for (bool found = reference.first_from(last.address, XREF_NOFLOW | XREF_CODE); found;
             found = reference.next_from())
            if (reference.type == fl_JN || reference.type == fl_JF)
                targets.insert(reference.to);
        const bool has_next = is_flow(get_flags(last.address + last.size));
        if (targets.empty())
            return false;
        if (!has_next && targets.size() == 1)
        {
            go(find_block(*targets.begin()));
            return true;
        }
        if (has_next)
        {
            // Each jump of its own decides about one target.
            for (auto target = targets.begin(); target != targets.end(); ++target)
            {
                const uint32_t condition =
                    translator_.builder().outside(1, "condition of a jump", {});
                const bool is_last = std::next(target) == targets.end();
                const uint32_t next = is_last ? find_next(source) : add_block();
                close_block(Block::End::branch, condition, {find_block(*target), next});
                if (!is_last)
                    open_block(next);
            }
            return true;
        }
        const uint32_t value = b.outside(code_.address_bits, "target of a jump", {});
        close_block(Block::End::computed, value, find_known_targets(last.address));
        return true;
    }

    // The blocks to which a computed jump goes as far as IDA knows.
    std::vector<uint32_t> find_known_targets(ea_t jump) const
    {
        std::vector<uint32_t> targets;
        std::unordered_set<uint32_t> known;
        xrefblk_t reference;
        for (bool found = reference.first_from(jump, XREF_NOFLOW | XREF_CODE); found;
             found = reference.next_from())
        {
            const auto block = first_blocks_.find(reference.to);
            if (block != first_blocks_.end() && known.insert(block->second).second)
                targets.push_back(block->second);
        }
        return targets;
    }

    void read_table(const SourceBlock &source, const minsn_t &jump, uint32_t value)
    {
        if (value == Step::none)
            value = translator_.read(jump.l);
        const uint32_t bits = std::min(translator_.builder().bits_of(value), 64u);
        std::optional<uint32_t> rest;
        if (jump.r.t == mop_c)
            for (size_t at = 0; at < jump.r.c->size(); ++at)
            {
                const uint32_t target = source.first + uint32_t(jump.r.c->targets[at]);
                if (jump.r.c->values[at].empty())
                {
                    rest = target;
                    continue;
                }
                Block::Target entry{target, {}};
                for (const auto &each : jump.r.c->values[at])
                    entry.values.push_back(Number(bits, uint64_t(each)).low());
                block_.targets.push_back(std::move(entry));
            }
        // Hex-Rays can know that no other value is possible.
        close_block(Block::End::table, value, {rest ? *rest : add_unknown_target()});
    }

    // The block that execution enters when nothing jumps.
    uint32_t find_next(const SourceBlock &source)
    {
        return source.next ? *source.next : find_block(source.end);
    }

    // Whether execution goes on after the last instruction, which is not a jump.
    bool goes_on(const SourceBlock &source, const std::vector<Group> &groups) const
    {
        if (source.is_fake || groups.empty() || !groups.back().is_decoded)
            return true;
        const Group &last = groups.back();
        return is_flow(get_flags(last.address + last.size));
    }

    // Instructions.

    // The numbers of an instruction that are addresses. `has_other` tells whether one of its
    // operands is the same number, but not an address.
    std::vector<uint64_t> find_addresses(const Group &group, bool *has_other) const
    {
        std::vector<uint64_t> addresses, others;
        const insn_t &instruction = group.instruction;
        const bool is_x86 = PH.id == PLFM_386;
        const bool has_base =
            is_x86 && (instruction.segpref == R_fs || instruction.segpref == R_gs);
        for (const op_t &operand : instruction.ops)
        {
            if (operand.type == o_void)
                break;
            const uint64_t value = operand.type == o_imm ? operand.value : operand.addr;
            // The operand has the whole address, and the loader can change it.
            const bool is_absolute =
                (operand.offb != 0 && exists_fixup(group.address + ea_t(operand.offb))) ||
                (is_fixed_ && is_mapped(ea_t(value)));
            // The distance from the instruction in 64-bit code.
            const bool is_relative =
                operand.type == o_near || operand.type == o_far ||
                (operand.type == o_mem && !(is_x86 && (!mode64(instruction) || operand.hasSIB)));
            const bool can_be_address =
                operand.type == o_mem || operand.type == o_displ || operand.type == o_imm;
            if (is_relative ||
                (can_be_address && is_absolute && !(has_base && operand.type != o_imm)))
                addresses.push_back(value);
            else if (can_be_address)
                others.push_back(value);
        }
        *has_other = std::any_of(others.begin(), others.end(), [&](uint64_t value)
                                 { return std::count(addresses.begin(), addresses.end(), value); });
        return addresses;
    }

    Translator::Instruction describe(const Group &group)
    {
        Translator::Instruction result;
        result.address = group.address;
        result.size = group.size;
        if (!group.is_decoded)
            return result;
        const insn_t &instruction = group.instruction;
        result.find_name = find_name;
        result.addresses = find_addresses(group, &result.has_other_number);
        if (PH.id != PLFM_386)
            return result;
        result.clears_vectors = vexpr(instruction) || evexpr(instruction) || xopexpr(instruction);
        result.has_ten_bytes = has_long_double(instruction);
        const op_t *distance = nullptr;
        switch (instruction.itype)
        {
        case NN_sal:
        case NN_sar:
        case NN_shl:
        case NN_shr:
        case NN_rol:
        case NN_ror:
        case NN_rcl:
        case NN_rcr:
            distance = &instruction.Op2;
            break;
        case NN_shld:
        case NN_shrd:
            distance = &instruction.Op3;
            break;
        case NN_scas:
            result.compared_register = reg2mreg(R_ax);
            [[fallthrough]];
        case NN_cmps:
        case NN_lods:
        case NN_movs:
        case NN_stos:
            result.string_step = uint32_t(get_dtype_size(instruction.Op1.dtype));
            result.direction = registers_.direction();
            break;
        default:
            break;
        }
        // A rule takes care of it by itself.
        if (distance && distance->type == o_reg && group.source != Group::Source::rule)
        {
            result.shift_register = reg2mreg(R_cx);
            result.shift_mask = op64(instruction) ? 63 : 31;
        }
        return result;
    }

    static Group decode(ea_t address)
    {
        Group group;
        group.address = address;
        group.is_decoded = decode_insn(&group.instruction, address) > 0;
        group.size = group.is_decoded ? group.instruction.size : 1;
        return group;
    }

    std::vector<Group> find_groups(const mba_t &microcode, const mblock_t &source)
    {
        std::vector<Group> groups;
        const auto add = [&](ea_t address) { groups.push_back(decode(address)); };
        const bool is_fake = (source.flags & MBL_FAKE) != 0;
        // They are large. Few instructions are shorter than this on average.
        if (!is_fake && source.start < source.end)
            groups.reserve(size_t(source.end - source.start) / 4 + 1);
        if (!is_fake)
            for (ea_t address = source.start; address < source.end; address += groups.back().size)
                add(address);
        size_t current = 0;
        for (const minsn_t *operation = source.head; operation; operation = operation->next)
        {
            const ea_t address = microcode.map_fict_ea(operation->ea);
            const auto has_address = [&](const Group &group)
            { return group.address <= address && address < group.address + group.size; };
            if (is_fake || groups.empty())
            {
                if (groups.empty() || !has_address(groups.back()))
                    add(address);
                current = groups.size() - 1;
            }
            else
                // What has no place here belongs to the instruction before it.
                for (size_t at = current; at < groups.size(); ++at)
                    if (has_address(groups[at]))
                    {
                        current = at;
                        break;
                    }
            groups[current].operations.push_back(operation);
        }
        for (Group &group : groups)
            find_source(group);
        return groups;
    }

    bool changes_stack_pointer(const Group &group) const
    {
        return std::any_of(group.operations.begin(), group.operations.end(),
                           [&](const minsn_t *operation)
                           {
                               if (operation->opcode == m_push || operation->opcode == m_pop)
                                   return true;
                               return operation->d.t == mop_r && operation->opcode != m_stx &&
                                      registers_.find(operation->d.r, 1).front() ==
                                          Place{registers_.stack_pointer().offset, 1};
                           });
    }

    static bool does_nothing(const std::vector<const minsn_t *> &operations)
    {
        return std::all_of(operations.begin(), operations.end(),
                           [](const minsn_t *operation) { return operation->opcode == m_nop; });
    }

    static bool calls_system(const std::vector<const minsn_t *> &operations)
    {
        return std::any_of(operations.begin(), operations.end(),
                           [](const minsn_t *operation)
                           {
                               const minsn_t *const call = operation->find_call(true);
                               return call && call->l.t == mop_h &&
                                      std::string(call->l.helper).rfind("sys_", 0) == 0;
                           });
    }

    static bool has_no_effect(const insn_t &instruction)
    {
        if (PH.id != PLFM_386)
            return instruction.get_canon_feature(PH) == 0;
        switch (instruction.itype)
        {
        case NN_nop:
        case NN_fnop:
        case NN_pause:
        // It only waits for the floating-point unit.
        case NN_wait:
        case NN_endbr32:
        case NN_endbr64:
        case NN_prefetch:
        case NN_prefetchw:
        case NN_prefetcht0:
        case NN_prefetcht1:
        case NN_prefetcht2:
        case NN_prefetchnta:
        case NN_prefetchwt1:
            return true;
        default:
            return (instruction.auxpref & aux_hint_nop) != 0;
        }
    }

    void find_source(Group &group)
    {
        if (!group.is_decoded)
            return;
        X86Rule rule = PH.id == PLFM_386 ? find_x86_rule(group.instruction) : X86Rule();
        // The microcode has the name and the arguments of a call of the kernel when its number
        // is known. Otherwise, it only has a result.
        if (PH.id == PLFM_386 && group.instruction.itype == NN_syscall)
            rule.replaces_microcode =
                rule.kind == X86Rule::Kind::plain && !calls_system(group.operations);
        const bool is_empty = does_nothing(group.operations);
        // A jump to the next instruction can have microcode that does not jump.
        const bool stays = !group.operations.empty() &&
                           !ends_block(group.operations.back()->opcode) &&
                           (rule.kind == X86Rule::Kind::jump || rule.kind == X86Rule::Kind::branch);
        // The microcode does not tell which one of two equal numbers is the address.
        bool has_other = false;
        if (!is_empty && !is_call(group.operations.back()->opcode) &&
            !ends_block(group.operations.back()->opcode))
            find_addresses(group, &has_other);
        if (is_empty && has_no_effect(group.instruction))
            group.source = Group::Source::nothing;
        else if (PH.id == PLFM_386 && (restores_x86_vectors(group.instruction.itype) ||
                                       changes_x87_stack(group.instruction.itype)))
            group.source = Group::Source::unknown;
        else if (rule.replaces_microcode || stays ||
                 ((is_empty || has_other || rule.changes_frame) &&
                  rule.kind != X86Rule::Kind::none && !changes_stack_pointer(group)))
        {
            group.source = Group::Source::rule;
            group.rule = rule;
            notes_.own_rules.push_back(group.address);
        }
        else if (is_empty || has_other)
            group.source = Group::Source::unknown;
    }

    // The instruction before which the operand has the value that the table needs, or the
    // number of groups when the jump can read it.
    size_t find_table_group(const std::vector<Group> &groups, const mop_t &operand) const
    {
        const auto overlaps = [&](mreg_t first, int size)
        {
            return operand.t != mop_r ||
                   (first < operand.r + operand.size && operand.r < first + size);
        };
        size_t found = groups.size();
        for (size_t at = groups.size() - 1; at-- > 0;)
        {
            const Group &group = groups[at];
            // Where a rule replaces the microcode, the microcode still tells what changes.
            if (group.source == Group::Source::rule && !group.rule.replaces_microcode)
            {
                const op_t &first = group.instruction.Op1;
                if (group.rule.kind == X86Rule::Kind::plain && first.type == o_reg &&
                    overlaps(reg2mreg(first.reg), int(get_dtype_size(first.dtype))))
                    found = at;
            }
            else if (std::any_of(group.operations.begin(), group.operations.end(),
                                 [&](const minsn_t *operation)
                                 {
                                     return operation->d.t == mop_r && operation->opcode != m_stx &&
                                            overlaps(operation->d.r, operation->d.size);
                                 }))
                break;
        }
        return found;
    }

    void translate(const Group &group, const minsn_t *jump)
    {
        switch (group.source)
        {
        case Group::Source::rule:
            add_x86_steps(translator_, group.instruction);
            return;
        case Group::Source::nothing:
            return;
        case Group::Source::unknown:
            forget(group);
            if (PH.id == PLFM_386 && group.is_decoded)
                add_x87_status(translator_, group.instruction);
            return;
        case Group::Source::microcode:
            break;
        }
        for (size_t number = 0; number < group.operations.size(); ++number)
        {
            const minsn_t &operation = *group.operations[number];
            if (&operation == jump || operation.opcode == m_nop ||
                is_overwritten(group.operations, number))
                continue;
            if (is_call(operation.opcode) && operation.l.t != mop_h)
            {
                const bool is_direct = operation.opcode == m_call && operation.l.t == mop_v;
                const CallFacts facts = describe_call(group, is_direct ? operation.l.g : BADADDR);
                translator_.execute(operation, &facts);
            }
            else
                translator_.execute(operation, nullptr);
        }
        if (PH.id == PLFM_386 && group.is_decoded)
            add_x87_status(translator_, group.instruction);
    }

    // Only the changed registers of the instruction are known.
    void forget(const Group &group)
    {
        const std::string name = find_name(group.address);
        notes_.unknown.emplace_back(group.address, name);
        Translator::Effects effects;
        const uint32_t feature = group.instruction.get_canon_feature(PH);
        const bool is_x86 = PH.id == PLFM_386;
        const bool is_alone = group.instruction.Op1.type == o_void;
        const bool is_x87 = is_x86 && is_x87_instruction(group.instruction, name);
        // Instructions without operands can use memory, too.
        effects.reads_memory = effects.writes_memory = is_alone && !is_x87;
        effects.changes_vectors = is_x86 && restores_x86_vectors(group.instruction.itype);
        effects.changes_x87 = is_x87 || effects.changes_vectors;
        for (uint32_t number = 0; number < UA_MAXOP; ++number)
        {
            const op_t &operand = group.instruction.ops[number];
            if (operand.type == o_void)
                break;
            const bool is_changed = has_cf_chg(feature, number);
            // The registers of x87, and those for the system, have kinds of their own.
            const bool is_register = is_x86 && operand.type >= o_idpspec0;
            if (operand.type != o_reg && operand.type != o_imm && !is_register)
            {
                effects.reads_memory = true;
                effects.writes_memory |=
                    is_changed &&
                    !(is_x86 && forget_x86_memory(translator_, group.instruction, operand, name));
            }
            if (operand.type != o_reg || !is_changed)
                continue;
            const mreg_t micro = reg2mreg(operand.reg);
            if (micro != mr_none)
                effects.registers.emplace_back(micro, uint32_t(get_dtype_size(operand.dtype)));
        }
        // Some registers are not operands.
        reg_accesses_t accesses;
        if (PH.get_reg_accesses(&accesses, group.instruction, 0) > 0)
            for (const reg_access_t &access : accesses)
                if (const mreg_t micro = reg2mreg(access.regnum);
                    micro != mr_none && (access.access_type & WRITE_ACCESS) != 0)
                    effects.registers.emplace_back(micro, 1);
        for (const mreg_t flag : {mr_cf, mr_zf, mr_sf, mr_of, mr_pf})
            effects.registers.emplace_back(flag, 1);
        translator_.forget(name, effects);
    }

    ReadNotes &notes_;
    const ReadOptions &options_;
    ea_t start_ = BADADDR;
    Code code_;
    RegisterMap registers_;
    Translator translator_;
    // The blocks point to their microcode. They have the numbers of the first blocks of the code.
    std::vector<Microcode> microcodes_;
    std::vector<SourceBlock> sources_;
    // Where the blocks begin and end for IDA, when the function is not read as a whole.
    std::map<ea_t, ea_t> flow_;
    // Of a function without a type.
    CallFacts default_call_;
    bool is_fixed_ = has_fixed_addresses();
    // The blocks at an address, those of them that Hex-Rays does not have, and those that
    // leave the function.
    std::map<ea_t, uint32_t> first_blocks_, splits_, exits_;
    // The block that gets the steps, and its number. It has no place in the code yet, because
    // new blocks would move it.
    Block block_;
    uint32_t number_ = 0;
};
} // namespace

Code read_function(ea_t address, ReadNotes *notes, const ReadOptions &options)
{
    if (!init_hexrays_plugin())
        throw std::runtime_error("there is no decompiler for this processor");
    const QuietMicrocode quiet;
    ReadNotes own;
    return Reader(address, notes ? *notes : own, options).run();
}
} // namespace chernobog::symbolic
