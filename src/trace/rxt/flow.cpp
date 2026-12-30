#include "flow.hpp"

namespace chernobog::trace::rxt
{
namespace
{
// Modes of Arm code. That of A64 and of A32 is zero.
constexpr uint8_t thumb_mode = 1, aarch32_state = 4;
constexpr uint8_t x86_64_mode = 64;
constexpr uint32_t sp = 13, lr = 14, pc = 15;

uint32_t read_half(Bytes bytes) { return uint32_t(bytes.data[0]) | uint32_t(bytes.data[1]) << 8; }
uint32_t read_word(Bytes bytes)
{
    return read_half(bytes) | read_half({bytes.data + 2, bytes.size - 2}) << 16;
}

// Something that writes the program counter. Values from the link register or
// the stack are return addresses by convention.
Flow write_pc(bool is_return) { return is_return ? Flow::ret : Flow::indirect_jump; }

bool is_x86_prefix(uint8_t byte)
{
    return byte == 0x26 || byte == 0x2e || byte == 0x36 || byte == 0x3e ||
           (byte >= 0x64 && byte <= 0x67) || byte == 0xf0 || byte == 0xf2 || byte == 0xf3;
}

// `operand` is the byte after the opcode, or -1.
Flow classify_x86_two_byte(unsigned opcode, int operand)
{
    if (opcode >= 0x80 && opcode <= 0x8f)
        return Flow::conditional_jump;
    // SYSRET and SYSEXIT
    if (opcode == 0x07 || opcode == 0x35)
        return Flow::ret;
    // SYSCALL, SYSENTER, VMCALL and VMMCALL
    if (opcode == 0x05 || opcode == 0x34 ||
        (opcode == 0x01 && (operand == 0xc1 || operand == 0xd9)))
        return Flow::system;
    return Flow::sequential;
}

Flow classify_x86_one_byte(unsigned opcode, int operand, bool is_long)
{
    if ((opcode >= 0x70 && opcode <= 0x7f) || (opcode >= 0xe0 && opcode <= 0xe3))
        return Flow::conditional_jump;
    const int extension = operand < 0 ? -1 : operand >> 3 & 7;
    switch (opcode)
    {
    case 0xc7:
        // XBEGIN
        return operand == 0xf8 ? Flow::conditional_jump : Flow::sequential;
    case 0xe9:
    case 0xea:
    case 0xeb:
        return Flow::jump;
    case 0xe8:
        return Flow::call;
    case 0x9a:
        return is_long ? Flow::sequential : Flow::call;
    case 0xff:
        if (extension == 2 || extension == 3)
            return Flow::indirect_call;
        return extension == 4 || extension == 5 ? Flow::indirect_jump : Flow::sequential;
    case 0xc2:
    case 0xc3:
    case 0xca:
    case 0xcb:
    case 0xcf:
        return Flow::ret;
    case 0xcc:
    case 0xcd:
    case 0xce:
    case 0xf1:
        return Flow::system;
    default:
        return Flow::sequential;
    }
}

Flow classify_x86(uint8_t mode, Bytes bytes)
{
    size_t at = 0;
    while (at < bytes.size && is_x86_prefix(bytes.data[at]))
        ++at;
    const auto next = [&] { return at < bytes.size ? int(bytes.data[at++]) : -1; };
    int opcode = next();
    if (opcode < 0)
        return Flow::unknown;
    // In other modes, these bytes are instructions with nothing or only one byte
    // after them.
    const size_t rest = bytes.size - at;
    const bool is_long = mode == x86_64_mode || mode == unknown_mode;
    const bool has_rex = is_long && (opcode & 0xf0) == 0x40 && (mode == x86_64_mode || rest);
    const bool has_rex2 = is_long && opcode == 0xd5 && (mode == x86_64_mode || rest > 1);
    bool is_two_byte = false;
    if (has_rex)
        opcode = next();
    else if (has_rex2)
    {
        // The highest bit selects the map of the opcode.
        const int prefix = next();
        is_two_byte = prefix >= 0 && prefix & 0x80;
        opcode = next();
        // JMPABS
        if (opcode == 0xa1 && !is_two_byte)
            return Flow::jump;
    }
    if (opcode == 0x0f && !is_two_byte)
    {
        is_two_byte = true;
        opcode = next();
    }
    if (opcode < 0)
        return Flow::unknown;
    const int operand = next();
    return is_two_byte ? classify_x86_two_byte(unsigned(opcode), operand)
                       : classify_x86_one_byte(unsigned(opcode), operand, mode == x86_64_mode);
}

Flow classify_a64(uint32_t word)
{
    switch (word >> 24)
    {
    case 0x14:
    case 0x15:
    case 0x16:
    case 0x17:
        return Flow::jump;
    case 0x94:
    case 0x95:
    case 0x96:
    case 0x97:
        return Flow::call;
    // RETAASPPC and RETABSPPC
    case 0x55:
        return Flow::ret;
    // Conditional, compare and test branches
    case 0x54:
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x37:
    case 0xb4:
    case 0xb5:
    case 0xb6:
    case 0xb7:
    case 0x74:
    case 0x75:
    case 0xf4:
    case 0xf5:
        return Flow::conditional_jump;
    case 0xd4:
        return Flow::system;
    // Bit 24 selects the forms that authenticate the target.
    case 0xd6:
    case 0xd7:
        switch (word >> 21 & 7)
        {
        case 0:
            return Flow::indirect_jump;
        case 1:
            return Flow::indirect_call;
        default:
            return Flow::ret;
        }
    default:
        return Flow::sequential;
    }
}

Flow classify_a32(uint32_t word)
{
    const uint32_t condition = word >> 28;
    const uint32_t n = word >> 16 & 15, d = word >> 12 & 15, m = word & 15;
    if (condition == 15)
    {
        if ((word & 0xfe000000) == 0xfa000000)
            return Flow::call;
        // RFE
        return (word & 0xfe500000) == 0xf8100000 ? Flow::ret : Flow::sequential;
    }
    switch (word & 0x0ff000f0)
    {
    // BX and BXJ
    case 0x01200010:
    case 0x01200020:
        return write_pc(m == lr);
    case 0x01200030:
        return Flow::indirect_call;
    // BKPT, HVC and SMC
    case 0x01200070:
    case 0x01400070:
    case 0x01600070:
        return Flow::system;
    case 0x01600060:
        return Flow::ret;
    default:
        break;
    }
    switch (word >> 25 & 7)
    {
    case 5:
        if (word & uint32_t(1) << 24)
            return Flow::call;
        return condition == 14 ? Flow::jump : Flow::conditional_jump;
    case 7:
        return word & uint32_t(1) << 24 ? Flow::system : Flow::sequential;
    // LDM
    case 4:
        return (word & 0x00108000) == 0x00108000 ? write_pc(n == sp) : Flow::sequential;
    // LDR. With bits 25 and 4 set, this is a media instruction.
    case 2:
    case 3:
        if (d != pc || (word & 0x00500000) != 0x00100000 || (word & 0x02000010) == 0x02000010)
            return Flow::sequential;
        return write_pc(n == sp);
    // Data processing apart from comparisons, multiplications and the remaining
    // loads and stores
    default:
        if (d != pc || (word & 0x01800000) == 0x01000000 || (word & 0x02000090) == 0x00000090)
            return Flow::sequential;
        return write_pc((word & 0x0fefffff) == 0x01a0f00e);
    }
}

Flow classify_thumb32(uint32_t first, uint32_t second)
{
    const uint32_t n = first & 15;
    if ((first & 0xf800) == 0xf000 && second & 0x8000)
    {
        switch (second & 0x5000)
        {
        case 0x1000:
            return Flow::jump;
        case 0x5000:
            return Flow::call;
        case 0x4000:
            if (!(second & 1))
                return Flow::call;
            // The loops of Armv8.1-M: LE and WLS
            return second & 0x2000 ? Flow::sequential : Flow::conditional_jump;
        default:
            break;
        }
        if ((first & 0x0380) != 0x0380)
            return Flow::conditional_jump;
        // Here the condition stands for other instructions.
        switch (first & 0xfff0)
        {
        case 0xf3c0:
            return Flow::indirect_jump;
        case 0xf3d0:
            return Flow::ret;
        // HVC and SMC
        case 0xf7e0:
        case 0xf7f0:
            return second & 0x2000 ? Flow::sequential : Flow::system;
        default:
            return Flow::sequential;
        }
    }
    switch (first & 0xfff0)
    {
    // TBB and TBH
    case 0xe8d0:
        return (second & 0xffe0) == 0xf000 ? Flow::indirect_jump : Flow::sequential;
    // LDM
    case 0xe890:
    case 0xe8b0:
    case 0xe910:
    case 0xe930:
        return second & 0x8000 ? write_pc(n == sp) : Flow::sequential;
    // RFE
    case 0xe810:
    case 0xe830:
    case 0xe990:
    case 0xe9b0:
        return Flow::ret;
    // LDR
    case 0xf850:
    case 0xf8d0:
        return second >> 12 == pc ? write_pc(n == sp) : Flow::sequential;
    default:
        return Flow::sequential;
    }
}

Flow classify_thumb(Bytes bytes)
{
    if (bytes.size < 2)
        return Flow::unknown;
    const uint32_t first = read_half(bytes);
    if (first >> 11 >= 0x1d)
        return bytes.size < 4
                   ? Flow::unknown
                   : classify_thumb32(first, read_half({bytes.data + 2, bytes.size - 2}));
    const uint32_t m = first >> 3 & 15, group = first >> 8;
    if (group >= 0xd0 && group <= 0xdd)
        return Flow::conditional_jump;
    if (group >= 0xe0 && group <= 0xe7)
        return Flow::jump;
    switch (group)
    {
    case 0xdf:
    case 0xbe:
        return Flow::system;
    // CBZ and CBNZ
    case 0xb1:
    case 0xb3:
    case 0xb9:
    case 0xbb:
        return Flow::conditional_jump;
    case 0x47:
        return first & 0x80 ? Flow::indirect_call : write_pc(m == lr);
    case 0xbd:
        return Flow::ret;
    // ADD and MOV with any register
    case 0x44:
        return (first & 0x87) == 0x87 ? Flow::indirect_jump : Flow::sequential;
    case 0x46:
        return (first & 0x87) == 0x87 ? write_pc(m == lr) : Flow::sequential;
    default:
        return Flow::sequential;
    }
}

Flow classify_riscv(Bytes bytes)
{
    // The calling convention passes return addresses in these registers.
    const auto is_link = [](uint32_t number) { return number == 1 || number == 5; };
    if (bytes.size < 2)
        return Flow::unknown;
    const uint32_t first = read_half(bytes);
    if ((first & 3) != 3)
    {
        const uint32_t number = first >> 7 & 31, group = first >> 13;
        if ((first & 3) == 1 && group == 5)
            return Flow::jump;
        if ((first & 3) == 1 && group >= 6)
            return Flow::conditional_jump;
        // C.JR, C.JALR and C.EBREAK have no second register.
        if ((first & 3) != 2 || group != 4 || first >> 2 & 31)
            return Flow::sequential;
        if (!(first >> 12 & 1))
            return write_pc(is_link(number));
        return number ? Flow::indirect_call : Flow::system;
    }
    if (bytes.size < 4)
        return Flow::unknown;
    const uint32_t word = read_word(bytes);
    const uint32_t d = word >> 7 & 31, s = word >> 15 & 31;
    switch (word & 0x7f)
    {
    case 0x63:
        return Flow::conditional_jump;
    case 0x6f:
        return is_link(d) ? Flow::call : Flow::jump;
    case 0x67:
        return is_link(d) ? Flow::indirect_call : write_pc(is_link(s));
    case 0x73:
        break;
    default:
        return Flow::sequential;
    }
    switch (word)
    {
    // ECALL and EBREAK
    case 0x00000073:
    case 0x00100073:
        return Flow::system;
    // SRET, MRET, MNRET and DRET
    case 0x10200073:
    case 0x30200073:
    case 0x70200073:
    case 0x7b200073:
        return Flow::ret;
    default:
        return Flow::sequential;
    }
}
} // namespace

Flow classify(Isa isa, uint8_t mode, Bytes bytes)
{
    switch (isa)
    {
    case Isa::x86_64:
        return classify_x86(mode, bytes);
    case Isa::aarch64:
        if (mode == unknown_mode)
            return Flow::unknown;
        if (mode & aarch32_state)
            return classify(Isa::aarch32, uint8_t(mode & ~aarch32_state), bytes);
        return bytes.size < 4 ? Flow::unknown : classify_a64(read_word(bytes));
    case Isa::aarch32:
        // The same bytes mean something else in each mode.
        if (mode == unknown_mode)
            return Flow::unknown;
        if (mode == thumb_mode)
            return classify_thumb(bytes);
        return bytes.size < 4 ? Flow::unknown : classify_a32(read_word(bytes));
    case Isa::cortex_m:
        return classify_thumb(bytes);
    case Isa::riscv64:
        return classify_riscv(bytes);
    default:
        return Flow::unknown;
    }
}
} // namespace chernobog::trace::rxt
