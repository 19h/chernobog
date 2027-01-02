#include "instructions.hpp"
#include "symbolic/code/helpers.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Deeper operands would need too much of the stack of the thread.
constexpr uint32_t most_depth = 200;

// The number of `arch_prctl` for Linux on x86-64.
constexpr uint64_t sets_segment = 158;

// The bytes of `places` that `removed` does not have, in as few places as possible.
std::vector<Place> remove_places(std::vector<Place> places, const std::vector<Place> &removed)
{
    std::sort(places.begin(), places.end(),
              [](const Place &a, const Place &b) { return a.offset < b.offset; });
    std::vector<Place> rest;
    uint32_t at = 0;
    for (const Place &place : places)
        for (at = std::max(at, place.offset); at < place.end(); ++at)
        {
            if (std::any_of(removed.begin(), removed.end(),
                            [&](const Place &other) { return other.contains({at, 1}); }))
                continue;
            if (!rest.empty() && rest.back().end() == at)
                ++rest.back().size;
            else
                rest.push_back({at, 1});
        }
    return rest;
}

// The micro registers that have an argument, or a part of it.
std::vector<std::pair<mreg_t, uint32_t>> list_registers(const CallFacts::Argument &argument,
                                                        uint32_t word)
{
    std::vector<std::pair<mreg_t, uint32_t>> registers;
    const auto add = [&](int number, uint32_t offset, uint32_t size)
    {
        if (const mreg_t micro = reg2mreg(number); micro != mr_none && size != 0)
            registers.emplace_back(micro + mreg_t(offset), size);
    };
    const argloc_t &location = argument.location;
    if (location.atype() == ALOC_REG1)
        add(location.reg1(), uint32_t(location.regoff()), argument.size);
    else if (location.atype() == ALOC_REG2)
    {
        add(location.reg1(), 0, std::min(argument.size, word));
        add(location.reg2(), 0, argument.size - std::min(argument.size, word));
    }
    return registers;
}

const char *name_of_operation(mcode_t code)
{
    switch (code)
    {
    case m_f2i:
        return "f2i";
    case m_f2u:
        return "f2u";
    case m_i2f:
        return "i2f";
    case m_u2f:
        return "u2f";
    case m_f2f:
        return "f2f";
    case m_fneg:
        return "fneg";
    case m_fadd:
        return "fadd";
    case m_fsub:
        return "fsub";
    case m_fmul:
        return "fmul";
    case m_fdiv:
        return "fdiv";
    case m_setp:
        return "funordered";
    case m_setnz:
    case m_jnz:
        return "fnot_equal";
    case m_setz:
    case m_jz:
        return "fequal";
    case m_setae:
    case m_jae:
        return "fgreater_or_equal";
    case m_setb:
    case m_jb:
        return "fless";
    case m_seta:
    case m_ja:
        return "fgreater";
    case m_setbe:
    case m_jbe:
        return "fless_or_equal";
    default:
        return "floating_point_operation";
    }
}
} // namespace

bool is_overwritten(const std::vector<const minsn_t *> &operations, size_t number)
{
    const minsn_t &first = *operations[number];
    if ((first.opcode != m_ldx && first.opcode != m_mov) || first.d.t != mop_r ||
        !(first.d.is_kreg() || get_temp_regs().reg.has(first.d.r)))
        return false;
    struct Uses : public mop_visitor_t
    {
        const mop_t &wanted;
        const mop_t *destination;
        Uses(const mop_t &wanted_, const mop_t *destination_)
            : wanted(wanted_), destination(destination_)
        {
        }
        int idaapi visit_mop(mop_t *operand, const tinfo_t *, bool) override
        {
            return operand != destination && operand->t == mop_r &&
                   operand->r < wanted.r + wanted.size && wanted.r < operand->r + operand->size;
        }
    };
    for (size_t at = number + 1; at < operations.size(); ++at)
    {
        const minsn_t &next = *operations[at];
        const bool writes = next.modifies_d() && next.d.t == mop_r;
        Uses uses(first.d, writes ? &next.d : nullptr);
        // The visitor does not change anything.
        if (const_cast<minsn_t &>(next).for_all_ops(uses) != 0)
            return false;
        if (writes && next.d.r <= first.d.r && first.d.r + first.d.size <= next.d.r + next.d.size)
            return true;
    }
    return false;
}

uint32_t Translator::bits_of(const mop_t &operand)
{
    return operand.size > 0 && uint32_t(operand.size) <= Number::most_bits / 8
               ? uint32_t(operand.size) * 8
               : 8;
}

uint32_t Translator::outside(uint32_t bits, const std::string &name, std::vector<uint32_t> of)
{
    return builder_->outside(bits, name, std::move(of));
}

std::string Translator::find_name() const
{
    const std::string name =
        instruction_.find_name ? instruction_.find_name(instruction_.address) : std::string();
    return name.empty() ? "instruction" : name;
}

void Translator::begin_instruction(Instruction instruction)
{
    instruction_ = std::move(instruction);
    known_.clear();
    written_.clear();
    shift_distance_ = Step::none;
    block_->marks.push_back(
        {instruction_.address, instruction_.size, uint32_t(block_->steps.size())});
    if (instruction_.shift_register != mr_none)
        shift_distance_ = builder_->calculate(Op::bit_and, read(instruction_.shift_register, 1),
                                              builder_->number(8, instruction_.shift_mask));
}

void Translator::end_instruction()
{
    const std::vector<Place> written = std::move(written_);
    written_.clear();
    const auto clear = [&](const std::optional<Place> &rest)
    {
        if (rest && std::none_of(written.begin(), written.end(),
                                 [&](const Place &other) { return other.overlaps(*rest); }))
            write_place(rest->offset, builder_->number(Number(rest->size * 8)));
    };
    for (const Place &place : written)
    {
        // The microcode does not always tell it.
        clear(registers_.find_upper_word(place));
        if (instruction_.clears_vectors)
            clear(registers_.find_upper_half(place));
    }
}

void Translator::use(mreg_t first, uint32_t size)
{
    uint32_t &known = used_[first];
    known = std::max(known, size);
}

uint32_t Translator::read_place(Place place)
{
    for (auto value = known_.rbegin(); value != known_.rend(); ++value)
    {
        if (value->place.contains(place))
            return builder_->extract(value->step, (place.offset - value->place.offset) * 8,
                                     place.size * 8);
        if (value->place.overlaps(place))
            break;
    }
    const uint32_t step = builder_->read(place);
    known_.push_back({place, step});
    return step;
}

void Translator::write_place(uint32_t offset, uint32_t step)
{
    const Place place{offset, builder_->bits_of(step) / 8};
    if (shift_distance_ != Step::none && offset < uint32_t(mr_first) && place.size == 1)
    {
        const uint32_t old = read_place(place);
        step = builder_->choose(builder_->is_zero(shift_distance_), old, step);
    }
    builder_->write(offset, step);
    // Entries that it covers in part would be wrong from now on.
    known_.erase(std::remove_if(known_.begin(), known_.end(),
                                [&](const Value &value) { return value.place.overlaps(place); }),
                 known_.end());
    known_.push_back({place, step});
    written_.push_back(place);
}

uint32_t Translator::read(mreg_t first, uint32_t size)
{
    use(first, size);
    const auto &unit = registers_.floating_unit();
    if (!unit || first != unit->status || size != 2)
        return read_all(first, size);
    // Comparisons write only the registers for single bits.
    const uint32_t rest = read_all(first, size);
    uint32_t result = Step::none, from = 0;
    const auto add = [&](uint32_t part)
    { result = result == Step::none ? part : builder_->join(part, result); };
    for (const auto &[bit, condition] : unit->conditions)
    {
        add(builder_->extract(rest, from, bit - from));
        use(condition, 1);
        add(builder_->extract(read_all(condition, 1), 0, 1));
        from = bit + 1;
    }
    add(builder_->extract(rest, from, size * 8 - from));
    return result;
}

constexpr uint32_t long_double_bits = 80;

uint32_t Translator::load(uint32_t address, uint32_t bits)
{
    if (!instruction_.has_ten_bytes || bits <= long_double_bits)
        return builder_->load(address, bits);
    return builder_->resize(builder_->load(address, long_double_bits), bits);
}

void Translator::store(uint32_t address, uint32_t step)
{
    if (instruction_.has_ten_bytes && builder_->bits_of(step) > long_double_bits)
        step = builder_->extract(step, 0, long_double_bits);
    builder_->store(address, step);
}

uint32_t Translator::read_all(mreg_t first, uint32_t size)
{
    uint32_t result = Step::none;
    for (const Place &place : registers_.find(first, size))
    {
        const uint32_t part = read_place(place);
        result = result == Step::none ? part : builder_->join(part, result);
    }
    return result;
}

void Translator::write(mreg_t first, uint32_t step)
{
    const uint32_t size = builder_->bits_of(step) / 8;
    use(first, size);
    uint32_t from = 0;
    for (const Place &place : registers_.find(first, size))
    {
        write_place(place.offset, builder_->extract(step, from, place.size * 8));
        from += place.size * 8;
    }
    if (const auto &unit = registers_.floating_unit(); unit && first == unit->status && size == 2)
        for (const auto &[bit, condition] : unit->conditions)
            write(condition, builder_->resize(builder_->extract(step, bit, 1), 8));
}

void Translator::write_status_rest(uint32_t step)
{
    const mreg_t status = registers_.floating_unit()->status;
    use(status, 2);
    for (const Place &place : registers_.find(status, 2))
        write_place(place.offset, step);
}

void Translator::write(const mop_t &operand, uint32_t step)
{
    switch (operand.t)
    {
    case mop_z:
        // Nobody wants the result.
        return;
    case mop_r:
        write(operand.r, step);
        return;
    case mop_v:
        store(read_address_of(operand), step);
        return;
    case mop_p:
    {
        const uint32_t low = std::min(bits_of(operand.pair->lop), builder_->bits_of(step) - 8);
        write(operand.pair->lop, builder_->extract(step, 0, low));
        write(operand.pair->hop, builder_->extract(step, low, builder_->bits_of(step) - low));
        return;
    }
    default:
        break;
    }
    // These exist only after Hex-Rays has worked on the function.
    Call call;
    call.kind = Call::Kind::instruction;
    call.name = "write of an operand of kind " + std::to_string(int(operand.t));
    call.arguments.push_back({step, ""});
    builder_->call(std::move(call));
}

uint32_t Translator::read_address_of(const mop_t &operand)
{
    if (operand.t == mop_v)
        // Hex-Rays has the address of something where the database shows a number that way.
        return constant(code_.address_bits, operand.g);
    return outside(code_.address_bits,
                   "address of an operand of kind " + std::to_string(int(operand.t)));
}

uint32_t Translator::read(const mop_t &operand, uint32_t depth)
{
    const uint32_t bits = bits_of(operand);
    if (depth > most_depth)
        return outside(bits, "nested operand");
    switch (operand.t)
    {
    case mop_r:
        return read(operand.r, bits / 8);
    case mop_n:
        // Where execution goes on after a call is an address, too.
        if (bits == code_.address_bits && operand.is_pcval())
            return builder_->address(operand.nnn->value);
        return constant(bits, operand.nnn->value);
    case mop_d:
        return evaluate(*operand.d, bits, depth + 1);
    case mop_v:
        return load(read_address_of(operand), bits);
    case mop_a:
        return builder_->resize(read_address_of(*operand.a), bits);
    case mop_p:
        return builder_->resize(
            builder_->join(read(operand.pair->hop, depth + 1), read(operand.pair->lop, depth + 1)),
            bits);
    case mop_fn:
    {
        uint8_t bytes[16] = {};
        const fpvalue_t &value = operand.fpc->fnum;
        const uint32_t size = bits / 8;
        const bool is_known =
            size == 2   ? value.to_half(reinterpret_cast<uint16 *>(bytes)) == REAL_ERROR_OK
            : size == 4 ? value.to_float(reinterpret_cast<float *>(bytes)) == REAL_ERROR_OK
            : size == 8 ? value.to_double(reinterpret_cast<double *>(bytes)) == REAL_ERROR_OK
            : size == 10 || size == 12 || size == 16 ? value.to_10bytes(bytes) == REAL_ERROR_OK
                                                     : false;
        if (is_known)
            return builder_->number(Number::from_bytes(bytes, size));
        return builder_->named(bits, std::string("constant ") + operand.dstr(), {});
    }
    case mop_str:
        return builder_->named(bits, std::string("string ") + operand.cstr, {});
    case mop_h:
        // The name of a constant, such as one that tells an atomic operation its order.
        return builder_->named(bits, operand.helper, {});
    default:
        // mop_S, mop_l and mop_sc exist only after Hex-Rays has worked on the function, and the
        // others are not values.
        return outside(bits, "operand of kind " + std::to_string(int(operand.t)));
    }
}

uint32_t Translator::constant(uint32_t bits, uint64_t value)
{
    if (bits == code_.address_bits &&
        std::count(instruction_.addresses.begin(), instruction_.addresses.end(), value))
        return builder_->address(value);
    return builder_->number(bits <= 64 ? Number(bits, value)
                                       : zero_extend(Number(64, value), bits));
}

uint32_t Translator::immediate(uint32_t bits, uint64_t value)
{
    return instruction_.has_other_number ? builder_->number(bits, value) : constant(bits, value);
}

uint32_t Translator::find_address(const mop_t &segment, const mop_t &offset, uint32_t depth)
{
    Builder &b = *builder_;
    const uint32_t distance = b.resize(read(offset, depth), code_.address_bits);
    if (segment.t == mop_z)
        return distance;
    const uint32_t selector = read(segment, depth);
    // Processors without segments have the number zero there.
    if (b.find_constant(selector) == uint64_t(0))
        return distance;
    std::optional<RegisterMap::Segment> found;
    if (b.step(selector).op == Op::read)
        found = registers_.find_segment(b.step(selector).value);
    if (found == RegisterMap::Segment::flat)
        return distance;
    if (found)
    {
        const std::optional<Place> &base =
            found == RegisterMap::Segment::fs ? registers_.fs_base() : registers_.gs_base();
        return b.calculate(Op::add, read_place(*base), distance);
    }
    return b.calculate(Op::add, outside(code_.address_bits, "start of a segment", {selector}),
                       distance);
}

uint32_t Translator::read_distance(const mop_t &operand, uint32_t depth)
{
    if (shift_distance_ != Step::none && operand.t == mop_r &&
        operand.r == instruction_.shift_register && operand.size == 1)
        return shift_distance_;
    return read(operand, depth);
}

// The last bit that the shift moved out.
uint32_t Translator::find_shift_flag(const minsn_t &instruction, uint32_t depth)
{
    Builder &b = *builder_;
    const uint32_t value = read(instruction.l, depth);
    const uint32_t distance = read_distance(instruction.r, depth);
    const uint32_t bits = b.bits_of(value);
    const uint32_t size = b.bits_of(distance);
    if (instruction.opcode == m_cfshl)
    {
        // One more bit at the top catches it.
        const uint32_t wide = b.resize(value, bits + 8);
        return b.extract(b.calculate(Op::shift_left, wide, distance), bits, 1);
    }
    const uint32_t before = b.calculate(Op::subtract, distance, b.number(size, 1));
    const uint32_t moved = b.extract(b.calculate(Op::shift_right, value, before), 0, 1);
    return b.choose(b.is_zero(distance), b.number(1, 0), moved);
}

uint32_t Translator::compare(mcode_t operation, uint32_t a, uint32_t b)
{
    Builder &at = *builder_;
    switch (operation)
    {
    case m_setz:
    case m_jz:
        return at.calculate(Op::equal, a, b);
    case m_setnz:
    case m_jnz:
        return at.invert(at.calculate(Op::equal, a, b));
    case m_setb:
    case m_jb:
        return at.calculate(Op::below, a, b);
    case m_setae:
    case m_jae:
        return at.invert(at.calculate(Op::below, a, b));
    case m_seta:
    case m_ja:
        return at.calculate(Op::below, b, a);
    case m_setbe:
    case m_jbe:
        return at.invert(at.calculate(Op::below, b, a));
    case m_setl:
    case m_jl:
        return at.calculate(Op::less, a, b);
    case m_setge:
    case m_jge:
        return at.invert(at.calculate(Op::less, a, b));
    case m_setg:
    case m_jg:
        return at.calculate(Op::less, b, a);
    default:
        // m_setle and m_jle.
        return at.invert(at.calculate(Op::less, b, a));
    }
}

uint32_t Translator::evaluate_floating(const minsn_t &instruction, uint32_t bits, uint32_t depth)
{
    std::vector<uint32_t> of{read(instruction.l, depth)};
    if (instruction.r.t != mop_z)
        of.push_back(read(instruction.r, depth));
    // The size of the operands belongs to the operation.
    const std::string name = std::string(name_of_operation(instruction.opcode)) + "." +
                             std::to_string(builder_->bits_of(of[0]));
    return builder_->named(bits, name, std::move(of));
}

uint32_t Translator::evaluate(const minsn_t &instruction, uint32_t bits, uint32_t depth)
{
    Builder &b = *builder_;
    // A micro instruction gives its operands the same size, and this makes sure of it.
    const auto read_pair = [&]
    {
        const uint32_t left = read(instruction.l, depth);
        const uint32_t right = b.resize(read(instruction.r, depth), b.bits_of(left));
        return instruction_.compared_register != mr_none && instruction.r.t == mop_r &&
                       instruction.r.r == instruction_.compared_register
                   ? std::pair(right, left)
                   : std::pair(left, right);
    };
    const auto calculate = [&](Op op)
    {
        const auto [left, right] = read_pair();
        return b.resize(b.calculate(op, left, right), bits);
    };
    const auto sign_of = [&](uint32_t step) { return b.extract(step, b.bits_of(step) - 1, 1); };
    const mcode_t operation = instruction.opcode;
    switch (operation)
    {
    case m_mov:
    case m_ldc:
        if (instruction_.string_step != 0 && instruction_.direction != mr_none &&
            instruction.l.t == mop_n && bits == code_.address_bits)
        {
            const Number up(bits, instruction_.string_step), down = negate(up);
            const Number found(bits, instruction.l.nnn->value);
            if (found == up || found == down)
                return b.choose(b.extract(read(instruction_.direction, 1), 0, 1), b.number(down),
                                b.number(up));
        }
        return b.resize(read(instruction.l, depth), bits);
    case m_ldx:
        return load(find_address(instruction.l, instruction.r, depth), bits);
    case m_neg:
        return b.resize(b.calculate(Op::negate, read(instruction.l, depth)), bits);
    case m_lnot:
        return b.resize(b.is_zero(read(instruction.l, depth)), bits);
    case m_bnot:
        return b.resize(b.calculate(Op::bit_not, read(instruction.l, depth)), bits);
    case m_xds:
        return b.resize_signed(read(instruction.l, depth), bits);
    case m_xdu:
    case m_low:
        return b.resize(read(instruction.l, depth), bits);
    case m_high:
    {
        const uint32_t whole = read(instruction.l, depth);
        const uint32_t from = b.bits_of(whole) > bits ? b.bits_of(whole) - bits : 0;
        return b.resize(b.extract(whole, from, b.bits_of(whole) - from), bits);
    }
    case m_add:
        return calculate(Op::add);
    case m_sub:
        return calculate(Op::subtract);
    case m_mul:
        return calculate(Op::multiply);
    case m_udiv:
        return calculate(Op::divide);
    case m_sdiv:
        return calculate(Op::divide_signed);
    case m_umod:
        return calculate(Op::remainder);
    case m_smod:
        return calculate(Op::remainder_signed);
    case m_or:
        return calculate(Op::bit_or);
    case m_and:
        return calculate(Op::bit_and);
    case m_xor:
        return calculate(Op::bit_xor);
    case m_shl:
    case m_shr:
    case m_sar:
    {
        const uint32_t value = read(instruction.l, depth);
        const uint32_t distance = read_distance(instruction.r, depth);
        const Op op = operation == m_shl   ? Op::shift_left
                      : operation == m_shr ? Op::shift_right
                                           : Op::shift_right_signed;
        return b.resize(b.calculate(op, value, distance), bits);
    }
    case m_cfadd:
    {
        const auto [left, right] = read_pair();
        return b.resize(b.calculate(Op::below, b.calculate(Op::add, left, right), left), bits);
    }
    case m_ofadd:
    {
        // The sum has a wrong sign. It should have one when left < -right, that is, unless
        // ~right < left.
        const auto [left, right] = read_pair();
        const uint32_t is_positive = b.calculate(Op::less, b.calculate(Op::bit_not, right), left);
        const uint32_t sign = sign_of(b.calculate(Op::add, left, right));
        return b.resize(b.calculate(Op::bit_xor, sign, b.invert(is_positive)), bits);
    }
    case m_seto:
    {
        // The difference has a wrong sign. In this form, a comparison of both flags is
        // left < right again.
        const auto [left, right] = read_pair();
        const uint32_t sign = sign_of(b.calculate(Op::subtract, left, right));
        return b.resize(b.calculate(Op::bit_xor, sign, b.calculate(Op::less, left, right)), bits);
    }
    case m_cfshl:
    case m_cfshr:
        return b.resize(find_shift_flag(instruction, depth), bits);
    case m_sets:
        return b.resize(sign_of(read(instruction.l, depth)), bits);
    case m_setp:
    {
        if (instruction.is_fpinsn())
            return evaluate_floating(instruction, bits, depth);
        const auto [left, right] = read_pair();
        return b.resize(b.calculate(Op::parity, b.calculate(Op::subtract, left, right)), bits);
    }
    case m_setnz:
    case m_setz:
    case m_setae:
    case m_setb:
    case m_seta:
    case m_setbe:
    case m_setg:
    case m_setge:
    case m_setl:
    case m_setle:
    {
        if (instruction.is_fpinsn())
            return evaluate_floating(instruction, bits, depth);
        const auto [left, right] = read_pair();
        return b.resize(compare(operation, left, right), bits);
    }
    case m_f2i:
    case m_f2u:
    case m_i2f:
    case m_u2f:
    case m_f2f:
    case m_fneg:
    case m_fadd:
    case m_fsub:
    case m_fmul:
    case m_fdiv:
        // A conversion to the same format only moves the number.
        if (operation == m_f2f && instruction.l.size == int(bits / 8))
            return read(instruction.l, depth);
        return evaluate_floating(instruction, bits, depth);
    case m_und:
        return b.undefined(bits);
    case m_ext:
    {
        // It is not known what the instruction does, but which operands it has.
        std::vector<uint32_t> of;
        for (const mop_t *operand : {&instruction.l, &instruction.r})
            if (operand->t != mop_z)
                of.push_back(read(*operand, depth));
        std::string name = find_name();
        if (instruction.d.t == mop_r)
        {
            qstring part;
            get_mreg_name(&part, instruction.d.r, instruction.d.size);
            name += std::string(".") + part.c_str();
        }
        return outside(bits, name, std::move(of));
    }
    case m_call:
    {
        const uint32_t result = call_helper(instruction, bits, depth);
        return result == Step::none ? outside(bits, "result of a call") : result;
    }
    default:
        // The others do not have a result.
        return outside(bits, "operation " + std::to_string(int(operation)));
    }
}

uint32_t Translator::find_condition(const minsn_t &instruction)
{
    Builder &b = *builder_;
    if (instruction.opcode == m_jcnd)
        return b.invert(b.is_zero(read(instruction.l)));
    if (instruction.is_fpinsn())
        return b.extract(evaluate_floating(instruction, 8, 0), 0, 1);
    const uint32_t left = read(instruction.l);
    const uint32_t right = b.resize(read(instruction.r), b.bits_of(left));
    return compare(instruction.opcode, left, right);
}

uint32_t Translator::find_target(const minsn_t &instruction)
{
    return find_address(instruction.r, instruction.d, 0);
}

void Translator::execute(const minsn_t &instruction, const CallFacts *facts)
{
    Builder &b = *builder_;
    switch (instruction.opcode)
    {
    case m_nop:
        return;
    case m_stx:
    {
        const uint32_t value = read(instruction.l);
        store(find_address(instruction.r, instruction.d, 0), value);
        return;
    }
    case m_push:
    {
        const Place pointer = registers_.stack_pointer();
        const uint32_t value = read(instruction.l);
        const uint32_t top = b.calculate(Op::subtract, read_place(pointer),
                                         b.number(pointer.size * 8, b.bits_of(value) / 8));
        b.store(top, value);
        write_place(pointer.offset, top);
        return;
    }
    case m_pop:
    {
        const Place pointer = registers_.stack_pointer();
        const uint32_t bits = bits_of(instruction.d);
        const uint32_t top = read_place(pointer);
        const uint32_t value = b.load(top, bits);
        write_place(pointer.offset, b.move(top, bits / 8));
        write(instruction.d, value);
        return;
    }
    case m_call:
        if (instruction.l.t != mop_h)
        {
            call_function(instruction, facts);
            return;
        }
        if (instruction.d.t == mop_f && !instruction.d.f->retregs.empty())
        {
            const mop_t &result = instruction.d.f->retregs[0];
            const uint32_t value = call_helper(instruction, bits_of(result), 0);
            if (value != Step::none)
                write(result, value);
            return;
        }
        call_helper(instruction, 0, 0);
        return;
    case m_icall:
        call_function(instruction, facts);
        return;
    case m_ext:
        if (instruction.d.t == mop_z)
        {
            Call call;
            call.kind = Call::Kind::instruction;
            call.name = find_name();
            for (const mop_t *operand : {&instruction.l, &instruction.r})
                if (operand->t != mop_z)
                    call.arguments.push_back({read(*operand), ""});
            b.call(std::move(call));
            return;
        }
        break;
    default:
        break;
    }
    if (instruction.d.t == mop_z)
        // Nothing gets the result, but parts of it can have an effect.
        for (const mop_t *operand : {&instruction.l, &instruction.r})
        {
            if (operand->t != mop_z)
                read(*operand);
        }
    else
    {
        destination_.reset();
        if (instruction.d.t == mop_r)
            if (const std::vector<Place> places =
                    registers_.find(instruction.d.r, bits_of(instruction.d) / 8);
                places.size() == 1)
                destination_ = places[0];
        write(instruction.d, evaluate(instruction, bits_of(instruction.d), 0));
        destination_.reset();
    }
}

std::vector<Place> Translator::find_places(const std::vector<std::pair<mreg_t, uint32_t>> &list)
{
    std::vector<Place> places;
    for (const auto &[first, size] : list)
    {
        use(first, size);
        for (const Place &place : registers_.find(first, size))
            places.push_back(place);
    }
    return places;
}

void Translator::forget(const std::string &name, const Effects &effects)
{
    Call call;
    call.kind = Call::Kind::instruction;
    call.name = name;
    const auto add = [&](Place place)
    {
        if (std::find(call.spoiled.begin(), call.spoiled.end(), place) == call.spoiled.end())
            call.spoiled.push_back(place);
    };
    for (const Place &place : find_places(effects.registers))
        add(registers_.find_whole(place));
    if (effects.changes_vectors)
        for (const Place &place : registers_.list_ymm())
            add(place);
    if (const auto &unit = registers_.floating_unit(); unit && effects.changes_x87)
    {
        std::vector<std::pair<mreg_t, uint32_t>> all{{unit->status, 2}};
        for (mreg_t number = 0; number < 8; ++number)
            all.emplace_back(unit->x87 + number * 16, 16);
        for (const auto &[bit, condition] : unit->conditions)
            all.emplace_back(condition, 1);
        for (const Place &place : find_places(all))
            add(place);
    }
    call.reads_memory = effects.reads_memory;
    call.writes_memory = effects.writes_memory;
    builder_->call(std::move(call));
    known_.clear();
}

// The offset in a segment has 32 bits as an argument, but the register with it can have more.
uint32_t Translator::read_argument(const std::string &name, const mop_t &argument, uint32_t depth)
{
    const uint32_t size = code_.address_bits / 8;
    if (argument.t == mop_r && uint32_t(argument.size) < size &&
        (name.rfind("__readfs", 0) == 0 || name.rfind("__readgs", 0) == 0 ||
         name.rfind("__writefs", 0) == 0 || name.rfind("__writegs", 0) == 0))
    {
        const std::vector<Place> places = registers_.find(argument.r, size);
        if (places.size() == 1 &&
            std::any_of(written_.begin(), written_.end(),
                        [&](const Place &place) { return place.contains(places[0]); }))
            return read(argument.r, size);
    }
    return read(argument, depth);
}

uint32_t Translator::call_helper(const minsn_t &instruction, uint32_t bits, uint32_t depth)
{
    Builder &b = *builder_;
    const bool has_facts = instruction.d.t == mop_f && instruction.d.f != nullptr;
    HelperUse use;
    use.name = instruction.l.t == mop_h ? instruction.l.helper : "function";
    use.bits = bits;
    use.fs_base = registers_.fs_base();
    use.gs_base = registers_.gs_base();
    std::vector<std::pair<mreg_t, uint32_t>> outputs;
    bool has_pointer = false;
    if (has_facts)
        for (const mcallarg_t &argument : instruction.d.f->args)
        {
            HelperArgument entry;
            if (argument.t == mop_a && argument.a->t == mop_r)
            {
                const uint32_t size = argument.a->size > 0 ? uint32_t(argument.a->size) : 1;
                const std::vector<Place> places = registers_.find(argument.a->r, size);
                if (places.size() == 1)
                    entry.place = places[0];
                outputs.emplace_back(argument.a->r, size);
                this->use(argument.a->r, size);
            }
            else
                entry.value = read_argument(use.name, argument, depth + 1);
            has_pointer |= !argument.type.empty() && argument.type.is_ptr();
            use.arguments.push_back(entry);
        }
    if (instruction.d.t == mop_f)
        for (const mop_t &result : instruction.d.f->retregs)
            if (result.t == mop_r && result.size > 0)
            {
                const std::vector<Place> places = registers_.find(result.r, uint32_t(result.size));
                if (places.size() == 1)
                    use.destination = places[0];
            }
    if (!use.destination)
        use.destination = destination_;

    const bool is_system = use.name.rfind("sys_", 0) == 0;
    if (!is_system)
        if (const std::optional<uint32_t> result = add_helper(b, use))
        {
            // It can have written a register that it got by its address.
            for (const auto &[first, size] : outputs)
                for (const Place &place : registers_.find(first, size))
                    known_.erase(std::remove_if(known_.begin(), known_.end(),
                                                [&](const Value &value)
                                                { return value.place.overlaps(place); }),
                                 known_.end());
            return *result;
        }

    std::vector<uint32_t> of;
    for (const HelperArgument &argument : use.arguments)
        if (argument.value != Step::none)
            of.push_back(argument.value);
        else if (argument.place)
            of.push_back(read_place(*argument.place));
    // The result of a calculation depends on nothing but the operands.
    const bool is_pure = !is_system && has_facts && !has_pointer &&
                         (instruction.d.f->flags & (FCI_PURE | FCI_NOSIDE)) != 0;
    if (is_pure && (bits != 0 || !outputs.empty()))
    {
        const uint32_t result = bits ? b.named(bits, use.name, of) : Step::none;
        for (size_t number = 0; number < outputs.size(); ++number)
            write(outputs[number].first,
                  b.named(outputs[number].second * 8, use.name + ".output" + std::to_string(number),
                          of));
        return result;
    }
    Call call;
    call.name = use.name;
    for (size_t number = 0; number < use.arguments.size(); ++number)
        if (use.arguments[number].value != Step::none)
            call.arguments.push_back(
                {use.arguments[number].value, instruction.d.f->args[number].name.c_str()});
    call.spoiled = find_places(outputs);
    if (is_system)
    {
        const uint32_t result = call_system(
            std::move(call), bits ? bits : code_.address_bits,
            use.name == "sys_arch_prctl" ? b.number(64, sets_segment) : uint32_t(Step::none));
        return bits ? result : Step::none;
    }
    call.kind = Call::Kind::instruction;
    call.reads_memory = call.writes_memory = has_pointer || !has_facts;
    b.call(std::move(call));
    known_.clear();
    return bits ? outside(bits, use.name + ".result") : Step::none;
}

uint32_t Translator::call_system(Call call, uint32_t bits, uint32_t number)
{
    Builder &b = *builder_;
    const std::optional<Place> &fs = registers_.fs_base(), &gs = registers_.gs_base();
    const std::optional<Place> first = registers_.find("rdi"), second = registers_.find("rsi");
    // Linux sets the start of a segment for a program that asks for it. Windows never does.
    const bool can_move =
        number != Step::none && fs && gs && first && second && inf_get_filetype() != f_PE;
    const uint32_t request = can_move ? read_place({first->offset, 4}) : uint32_t(Step::none),
                   start = can_move ? read_place(*second) : uint32_t(Step::none),
                   old_fs = can_move ? read_place(*fs) : uint32_t(Step::none),
                   old_gs = can_move ? read_place(*gs) : uint32_t(Step::none);

    call.kind = Call::Kind::system;
    call.reads_memory = call.writes_memory = true;
    // The processor keeps the next address and the flags there while the kernel runs.
    for (const char *name : {"rcx", "r11"})
        if (const std::optional<Place> place = registers_.find(std::string(name));
            place &&
            std::find(call.spoiled.begin(), call.spoiled.end(), *place) == call.spoiled.end())
            call.spoiled.push_back(*place);
    const std::string name = call.name + ".result";
    b.call(std::move(call));
    known_.clear();
    const uint32_t result = outside(bits, name);
    if (!can_move)
        return result;

    const auto both = [&](uint32_t one, uint32_t other)
    { return b.calculate(Op::bit_and, one, other); };
    const uint32_t is_done =
        both(b.calculate(Op::equal, number, b.number(64, sets_segment)), b.is_zero(result));
    const auto move = [&](const Place &place, uint64_t wanted, uint32_t old)
    {
        const uint32_t is_wanted = b.calculate(Op::equal, request, b.number(32, wanted));
        write_place(place.offset, b.choose(both(is_done, is_wanted), start, old));
    };
    move(*fs, 0x1002, old_fs);
    move(*gs, 0x1001, old_gs);
    return result;
}

uint32_t Translator::read_location(const argloc_t &location, uint32_t size)
{
    Builder &b = *builder_;
    const auto read_register = [&](int number, uint32_t offset, uint32_t bytes)
    {
        const mreg_t micro = reg2mreg(number);
        return micro == mr_none ? outside(bytes * 8, "argument")
                                : read(micro + mreg_t(offset), bytes);
    };
    const uint32_t word = code_.address_bits / 8;
    switch (location.atype())
    {
    case ALOC_REG1:
        return read_register(location.reg1(), uint32_t(location.regoff()), size);
    case ALOC_REG2:
        if (size > word)
        {
            const uint32_t low = read_register(location.reg1(), 0, word);
            return b.join(read_register(location.reg2(), 0, size - word), low);
        }
        return read_register(location.reg1(), 0, size);
    case ALOC_STACK:
        return b.load(b.move(read_place(registers_.stack_pointer()), uint64_t(location.stkoff())),
                      size * 8);
    default:
        return outside(size * 8, "argument");
    }
}

void Translator::call_function(const minsn_t &instruction, const CallFacts *facts)
{
    Builder &b = *builder_;
    Call call;
    if (instruction.opcode == m_icall)
        call.target = find_address(instruction.l, instruction.r, 0);
    else if (instruction.l.t == mop_v)
        call.target = b.address(instruction.l.g);
    else
        call.target = b.resize(read(instruction.l), code_.address_bits);
    add_call(std::move(call), facts);
}

void Translator::call(uint32_t target, const CallFacts &facts)
{
    Call call;
    call.target = target;
    add_call(std::move(call), &facts);
}

void Translator::add_call(Call call, const CallFacts *facts)
{
    Builder &b = *builder_;
    if (facts)
    {
        call.name = facts->name;
        call.returns = facts->returns;
        for (const CallFacts::Argument &argument : facts->arguments)
            call.arguments.push_back(
                {read_location(argument.location, argument.size), argument.name});
        if (facts->has_more_arguments)
        {
            std::vector<Place> used;
            for (const CallFacts::Argument &argument : facts->arguments)
                for (const Place &place :
                     find_places(list_registers(argument, code_.address_bits / 8)))
                    used.push_back(place);
            for (const Place &place : registers_.list_arguments())
                if (std::none_of(used.begin(), used.end(),
                                 [&](const Place &other) { return other.overlaps(place); }))
                    call.more.push_back(place);
        }
        call.results = facts->has_unknown_result ? std::vector<Place>{registers_.result()}
                                                 : find_places(facts->results);
        call.spoiled = remove_places(facts->free, call.results);
    }
    b.call(std::move(call));
    known_.clear();
}
} // namespace chernobog::symbolic
