#pragma once
#include "../../common/warn_off.h"
#include <hexrays.hpp>
#include "../../common/warn_on.h"

namespace chernobog::mba_smt
{
// Only propagated, pure helpers with no surviving call effects can be
// represented by a scalar operation. A named function is not a helper.
inline mcode_t packed_qword_helper(const minsn_t &call)
{
    if (call.opcode != m_call || call.iprops != 0 || call.l.t != mop_h || !call.l.helper ||
        call.l.oprops || call.r.t != mop_z || call.d.t != mop_f || !call.d.f || call.d.size != 16 ||
        (call.d.oprops & ~OPROP_UDT))
        return m_nop;

    const auto &info = *call.d.f;
    constexpr int required = FCI_PROP | FCI_PURE;
    if ((info.flags & required) != required ||
        (info.flags & ~(required | FCI_FINAL | FCI_SPLOK | FCI_NOSIDE)) || info.callee != BADADDR ||
        info.role != ROLE_UNK || info.solid_args != 2 || info.args.size() != 2 ||
        info.cc != CM_CC_FASTCALL || info.return_type.get_size() != 16 || info.call_spd ||
        info.stkargs_top || !info.return_argloc.is_badloc() || !info.visible_memory.empty() ||
        !info.fti_attrs.empty() || !info.retregs.empty() || !info.spoiled.empty() ||
        !info.return_regs.empty() || !info.pass_regs.empty() || !info.dead_regs.empty())
        return m_nop;
    for (const auto &arg : info.args)
        if (arg.size != 16 || arg.type != info.return_type || arg.type.is_volatile() || arg.flags ||
            !arg.argloc.is_badloc() || (arg.oprops & ~OPROP_UDT))
            return m_nop;

    if (call.is_helper("_mm_add_epi64"))
        return m_add;
    if (call.is_helper("_mm_sub_epi64"))
        return m_sub;
    if (call.is_helper("_mm_and_si128"))
        return m_and;
    if (call.is_helper("_mm_or_si128"))
        return m_or;
    if (call.is_helper("_mm_xor_si128"))
        return m_xor;
    return m_nop;
}

// A zero extension preserves exactly one scalar word. Unknown vector
// producers (including loads and calls) are not scalar leaves.
inline mcode_t packed_qword_opcode(const minsn_t &call)
{
    const auto operation = packed_qword_helper(call);
    if (operation != m_nop)
        for (const auto &arg : call.d.f->args)
            if (arg.t != mop_d || !arg.d || arg.d->opcode != m_xdu || arg.d->d.t != mop_z ||
                arg.d->d.size != 16 || (arg.d->d.oprops & ~OPROP_UDT) || arg.d->iprops ||
                arg.d->r.t != mop_z || arg.d->l.size != 8)
                return m_nop;
    return operation;
}

inline mcode_t packed_low_qword(const minsn_t &ins)
{
    if (ins.opcode != m_low || ins.d.size != 8 || ins.r.t != mop_z || ins.l.size != 16 ||
        (ins.l.oprops & ~OPROP_UDT) || ins.l.t != mop_d || !ins.l.d)
        return m_nop;
    return packed_qword_opcode(*ins.l.d);
}
} // namespace chernobog::mba_smt
