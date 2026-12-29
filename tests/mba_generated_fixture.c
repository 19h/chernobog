// x86-64 ELF, GCC -O0 -msse2. Keep the individual register versions visible.
#include <stdint.h>

__attribute__((aligned(16), used)) const uint64_t lanes[2] = {255, 255};
__attribute__((aligned(16), used)) const uint64_t altered[2] = {255, 254};
__attribute__((aligned(16), used)) uint64_t writable[2] = {255, 255};

// Build a pair of bytes in the low word of each qword before saturation.
#define PAIR(pair, low, high)                                                                      \
    "movdqa %xmm7, %xmm6\n"                                                                        \
    "movdqa %xmm3, " pair "\n"                                                                     \
    "psrlq $" low ", %xmm6\n"                                                                      \
    "psrlq $" high ", " pair "\n"                                                                  \
    "movsd %xmm6, " pair "\n"

#define VECTOR_CASE(name, mask, shift, clobber)                                                    \
    __attribute__((naked, noinline, no_stack_protector)) void name(                                \
        uint64_t x, const uint64_t *word, uint64_t *out)                                           \
    {                                                                                              \
        __asm__("movq %rdi, %xmm7\n"                                                               \
                "pshufd $0x44, %xmm7, %xmm3\n" PAIR("%xmm0", "16", "24") PAIR("%xmm1", "32", "40") \
                    PAIR("%xmm2", "48", shift) "movd %edi, %xmm4\n"                                \
                                               "psrld $8, %xmm4\n"                                 \
                                               "punpcklqdq %xmm4, %xmm7\n"                         \
                                               "movapd " mask "(%rip), %xmm5\n"                    \
                                               "pand %xmm5, %xmm7\n"                               \
                                               "andpd %xmm5, %xmm0\n"                              \
                                               "andpd %xmm5, %xmm1\n"                              \
                                               "andpd %xmm5, %xmm2\n"                              \
                                               "packuswb %xmm0, %xmm7\n"                           \
                                               "packuswb %xmm2, %xmm1\n"                           \
                                               "packuswb %xmm1, %xmm7\n"                           \
                                               "packuswb %xmm7, %xmm7\n" clobber                   \
                                               "movq (%rsi), %xmm6\n"                              \
                                               "pcmpeqd %xmm1, %xmm1\n"                            \
                                               "pxor %xmm7, %xmm1\n"                               \
                                               "pxor %xmm6, %xmm1\n"                               \
                                               "movq %xmm1, (%rdx)\n"                              \
                                               "ret");                                             \
    }

VECTOR_CASE(unpack_bytes, "lanes", "56", "")
VECTOR_CASE(changed_lane, "lanes", "48", "")
VECTOR_CASE(changed_mask, "altered", "56", "")
VECTOR_CASE(dynamic_mask, "writable", "56", "")
VECTOR_CASE(changed_input, "lanes", "56", "xor %edi, %edi\n")

#define INDEX_CASE(name, clobber)                                                                  \
    __attribute__((naked, noinline, no_stack_protector)) uint64_t name(const uint8_t *input)       \
    {                                                                                              \
        __asm__("movzbl (%rdi), %r9d\n"                                                            \
                "imull $0x33333334, %r9d, %eax\n" clobber "addl $0x33333334, %eax\n"               \
                "lea (%rax,%rax,4), %rax\n"                                                        \
                "shr $32, %rax\n"                                                                  \
                "ret");                                                                            \
    }

INDEX_CASE(cycle_index, "")
INDEX_CASE(changed_byte, "movb $0, %r9b\n")

int main(void)
{
    uint64_t x = UINT64_C(0xb47329f025ac01d6);
    uint64_t word = UINT64_C(0xfc10298e34657dab), out;
    for (unsigned i = 0; i < 256; ++i)
    {
        uint8_t b = (uint8_t)i;
        if (cycle_index(&b) != (i + 1) % 5 || changed_byte(&b) != (i + 1) % 5)
            return 1;
        unpack_bytes(x, &word, &out);
        if (out != (~x ^ word))
            return 1;
        changed_input(x, &word, &out);
        if (out != (~x ^ word))
            return 1;
        changed_lane(x, &word, &out);
        if (out !=
            (~((x & UINT64_C(0x00ffffffffffffff)) | ((x & UINT64_C(0xff000000000000)) << 8)) ^
             word))
            return 1;
        changed_mask(x, &word, &out);
        if (out != (~(x & UINT64_C(0xfefffefffefffeff)) ^ word))
            return 1;
        dynamic_mask(x, &word, &out);
        if (out != (~x ^ word))
            return 1;
        x = x * UINT64_C(6364136223846793005) + 1;
    }
    return 0;
}
