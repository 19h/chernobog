#!/usr/bin/env python3
"""Write an assembler program that executes the instructions of x86-64 with many values.

    python3 tests/symbolic_instructions.py > instructions.S
    gcc -nostdlib -static -no-pie -o instructions instructions.S

Other programs execute an instruction only with the values that they happen to need. This one
has a function for each form of an instruction, and calls it with numbers from the ends of the
range, with and without a carry. A recording of it shows for each form whether its translation
is right; see tests/symbolic_acceptance.py. It uses nothing beyond AVX2, BMI2, ADX, SHA, x87 and
MMX.

With an argument, the program also writes what every call has changed to its output, 256 bytes
for each. Run in this way by the processor and by rax-user, it shows where the two differ:

    ./instructions x > processor.bin
    rax-user ./instructions x > rax.bin
    python3 tests/symbolic_instructions.py --compare processor.bin rax.bin
"""

import collections
import struct
import sys

SIZES = {1: "b", 2: "w", 4: "l", 8: "q"}
FIRST = {1: "%cl", 2: "%cx", 4: "%ecx", 8: "%rcx"}
SECOND = {1: "%dl", 2: "%dx", 4: "%edx", 8: "%rdx"}
THIRD = {4: "%r8d", 8: "%r8"}
ACCUMULATOR = {1: "%al", 2: "%ax", 4: "%eax", 8: "%rax"}
CONDITIONS = "o no b ae e ne be a s ns p np l ge le g".split()

# The values of the operands. The driver takes all pairs.
NUMBERS = [
    0x0,
    0x1,
    0x7F,
    0x80,
    0xFF,
    0x7FFF,
    0x8000,
    0x7FFFFFFF,
    0x80000000,
    0xFFFFFFFF,
    0x7FFFFFFFFFFFFFFF,
    0x8000000000000000,
    0xFFFFFFFFFFFFFFFF,
    0x0123456789ABCDEF,
    0xFEDCBA9876543210,
    0x80FF7F0180FF7F01,
]


def list_integer_forms():
    """Lines of assembler that use RCX, RDX, R8 and RAX, or memory at (RDI)."""
    for name in "add or adc sbb and sub xor cmp test".split():
        for size, letter in SIZES.items():
            yield "%s%s %s, %s" % (name, letter, SECOND[size], FIRST[size])
            yield "%s%s %s, (%%rdi)" % (name, letter, SECOND[size])
            if name != "test":
                yield "%s%s (%%rdi), %s" % (name, letter, FIRST[size])
            for number in ("$-1", "$1"):
                yield "%s%s %s, %s" % (name, letter, number, FIRST[size])
                yield "%s%s %s, (%%rdi)" % (name, letter, number)
            if name not in ("cmp", "test"):
                yield "lock %s%s %s, (%%rdi)" % (name, letter, SECOND[size])
    for name in "inc dec neg not".split():
        for size, letter in SIZES.items():
            yield "%s%s %s" % (name, letter, FIRST[size])
            yield "%s%s (%%rdi)" % (name, letter)
            yield "lock %s%s (%%rdi)" % (name, letter)
    for size, letter in SIZES.items():
        for prefix in ("", "lock "):
            yield "%sxadd%s %s, (%%rdi)" % (prefix, letter, SECOND[size])
            yield "%scmpxchg%s %s, (%%rdi)" % (prefix, letter, SECOND[size])
        yield "xadd%s %s, %s" % (letter, SECOND[size], FIRST[size])
        yield "cmpxchg%s %s, %s" % (letter, SECOND[size], FIRST[size])
        yield "xchg%s %s, %s" % (letter, SECOND[size], FIRST[size])
        yield "xchg%s %s, (%%rdi)" % (letter, SECOND[size])
        yield "mul%s %s" % (letter, FIRST[size])
        yield "mul%s (%%rdi)" % letter
        yield "imul%s %s" % (letter, FIRST[size])
        for name in "shl shr sar rol ror rcl rcr".split():
            yield "%s%s $1, %s" % (name, letter, SECOND[size])
            yield "%s%s $%d, %s" % (name, letter, size * 8 - 1, SECOND[size])
            yield "%s%s $3, (%%rdi)" % (name, letter)
            yield "%s%s %%cl, %s" % (name, letter, SECOND[size])
            yield "%s%s %%cl, (%%rdi)" % (name, letter)
    for size in (2, 4, 8):
        letter = SIZES[size]
        yield "imul%s %s, %s" % (letter, SECOND[size], FIRST[size])
        yield "imul%s (%%rdi), %s" % (letter, FIRST[size])
        yield "imul%s $-7, %s, %s" % (letter, SECOND[size], FIRST[size])
        yield "imul%s $1000, %s, %s" % (letter, SECOND[size], FIRST[size])
        for name in ("shld", "shrd"):
            yield "%s%s $5, %s, %s" % (name, letter, SECOND[size], ACCUMULATOR[size])
            yield "%s%s %%cl, %s, %s" % (name, letter, SECOND[size], ACCUMULATOR[size])
            yield "%s%s %%cl, %s, (%%rdi)" % (name, letter, SECOND[size])
        for name in "bt bts btr btc".split():
            yield "%s%s %s, %s" % (name, letter, SECOND[size], FIRST[size])
            yield "%s%s $%d, %s" % (name, letter, size * 8 - 3, FIRST[size])
            yield "%s%s $9, (%%rdi)" % (name, letter)
            if name != "bt":
                yield "lock %s%s $9, (%%rdi)" % (name, letter)
        for name in "bsf bsr popcnt tzcnt lzcnt".split():
            yield "%s%s %s, %s" % (name, letter, SECOND[size], FIRST[size])
            yield "%s%s (%%rdi), %s" % (name, letter, FIRST[size])
        for condition in CONDITIONS:
            yield "cmov%s%s %s, %s" % (condition, letter, SECOND[size], FIRST[size])
        yield "cmovb%s (%%rdi), %s" % (letter, FIRST[size])
        yield "movbe%s (%%rdi), %s" % (letter, FIRST[size])
        yield "movsb%s %%dl, %s" % (letter, FIRST[size])
        yield "movzb%s %%dl, %s" % (letter, FIRST[size])
        yield "movzb%s %%dh, %s" % (letter, FIRST[size]) if size != 8 else "nop"
        yield "lea%s -8(%%rcx,%%rdx,4), %s" % (letter, ACCUMULATOR[size])
    for size in (4, 8):
        letter = SIZES[size]
        yield "movsw%s %%dx, %s" % (letter, FIRST[size])
        yield "movzw%s %%dx, %s" % (letter, FIRST[size])
        yield "bswap%s %s" % (letter, FIRST[size])
        yield "andn%s %s, %s, %s" % (letter, SECOND[size], FIRST[size], ACCUMULATOR[size])
        yield "bextr%s %s, %s, %s" % (letter, SECOND[size], FIRST[size], ACCUMULATOR[size])
        for name in "blsi blsr blsmsk".split():
            yield "%s%s %s, %s" % (name, letter, FIRST[size], ACCUMULATOR[size])
        for name in "bzhi sarx shlx shrx".split():
            yield "%s%s %s, %s, %s" % (
                name,
                letter,
                SECOND[size],
                FIRST[size],
                ACCUMULATOR[size],
            )
        for name in ("pdep", "pext", "mulx"):
            yield "%s%s %s, %s, %s" % (name, letter, FIRST[size], THIRD[size], ACCUMULATOR[size])
        yield "rorx%s $7, %s, %s" % (letter, FIRST[size], ACCUMULATOR[size])
        yield "adcx%s %s, %s" % (letter, SECOND[size], FIRST[size])
        yield "adox%s %s, %s" % (letter, SECOND[size], FIRST[size])
    yield "movslq %edx, %rcx"
    yield "addb %dh, %cl"
    yield "subb %cl, %dh"
    yield "movb %dh, %ch"
    for condition in CONDITIONS:
        yield "set%s %%cl" % condition
    yield "setc (%rdi)"
    for name in "cbtw cwtl cltq cwtd cltd cqto lahf sahf clc stc cmc cld".split():
        yield name
    for name in ("cmpxchg8b", "cmpxchg16b"):
        yield name + " (%rdi)"
        yield "lock %s (%%rdi)" % name
    yield "pushfq; popq %rcx"
    yield "crc32b %dl, %ecx"
    yield "crc32l %edx, %ecx"
    yield "crc32q %rdx, %rcx"
    # The divisor is not zero, and the quotient fits.
    for size, letter in ((4, "l"), (8, "q")):
        yield "orq $1, %%rcx; xorl %%edx, %%edx; div%s %s" % (letter, FIRST[size])
        sign = "cltd" if size == 4 else "cqto"
        yield "andq $0x7f, %%rcx; orq $3, %%rcx; %s; idiv%s %s" % (sign, letter, FIRST[size])
    yield "orb $1, %cl; movzbl %al, %eax; divb %cl"
    for prefix, name, letters in (("rep ", "movs", "bwlq"), ("rep ", "stos", "bwlq")):
        for letter in letters:
            yield "movl $3, %%ecx; leaq 32(%%rdi), %%rsi; %s%s%s" % (prefix, name, letter)
            yield "leaq 32(%%rdi), %%rsi; %s%s" % (name, letter)
    for name in ("cmps", "scas"):
        for letter in "bwlq":
            for prefix in ("repe ", "repne "):
                yield "movl $3, %%ecx; leaq 32(%%rdi), %%rsi; %s%s%s" % (prefix, name, letter)
            yield "leaq 32(%%rdi), %%rsi; %s%s" % (name, letter)
    for letter in "bwlq":
        yield "leaq 32(%%rdi), %%rsi; lods%s" % letter
    # Downwards.
    for name in ("movs", "stos", "cmps", "scas", "lods"):
        yield "leaq 32(%%rdi), %%rsi; std; %sl; cld" % name
    for form in ("rep movsb", "rep stosw", "repe cmpsl", "repne scasb"):
        yield "movl $3, %%ecx; leaq 32(%%rdi), %%rsi; std; %s; cld" % form
    # The distance in bits can lead out of the operand, on both sides.
    for size, letter in ((2, "w"), (4, "l"), (8, "q")):
        for name in "bt bts btr btc".split():
            yield "movsbq %%dl, %%rdx; %s%s %s, (%%rdi)" % (name, letter, SECOND[size])
    yield "pushfw; popw %cx"
    yield "andl $0x8d5, %ecx; orl $0x202, %ecx; pushq %rcx; popfq"
    yield "pushq %rdx; popq (%rdi)"
    yield "pushw %dx; popw %cx"
    yield "pushq $-3; popq %rcx"
    yield "xchgq %rcx, %rdx; pushq (%rdi); popq %rax"
    yield "enter $32, $0; leave"
    yield "pushq %rdx; popq -16(%rsp); movq -16(%rsp), %rcx"
    yield "pushq (%rsp); popq %rcx"
    yield "pushq %rsp; popq %rsp"
    # The direction comes from another block.
    yield "leaq 32(%rdi), %rsi; std; jmp 1f; 1: movsl; cld"
    yield "leaq 32(%rdi), %rsi; std; jc 1f; cld; 1: movsw; cld"
    yield "movl $3, %ecx; leaq 32(%rdi), %rsi; std; jmp 1f; 1: rep movsb; cld"
    yield "std; jmp 1f; 1: scasb; cld"
    yield "jc 1f; 1: incq %rax"
    yield "jmp 1f; 1: incq %rax"
    yield "pushfq; orq $0x400, (%rsp); popfq; stosl; cld"
    yield "pushq %rbx; movq %rdi, %rbx; andl $31, %eax; xlatb; popq %rbx"
    for name in ("loop", "loope", "loopne"):
        yield "movl $3, %%ecx; 1: addq %%rdx, %%rax; %s 1b" % name
    yield "jrcxz 1f; incq %rax; 1:"
    yield "jecxz 1f; incq %rax; 1:"
    for size, letter in ((4, "l"), (8, "q")):
        yield "movnti%s %s, (%%rdi)" % (letter, SECOND[size])
        yield "tzcnt%s %s, %s; jc 1f; incq %%rax; 1:" % (letter, SECOND[size], FIRST[size])


VECTOR = """
    paddb paddw paddd paddq psubb psubw psubd psubq paddsb paddsw paddusb paddusw psubsb psubsw
    psubusb psubusw pmullw pmulhw pmulhuw pmuludq pmaddwd psadbw pavgb pavgw pand pandn por pxor
    pcmpeqb pcmpeqw pcmpeqd pcmpgtb pcmpgtw pcmpgtd pmaxub pminub pmaxsw pminsw punpcklbw
    punpcklwd punpckldq punpcklqdq punpckhbw punpckhwd punpckhdq punpckhqdq packsswb packssdw
    packuswb psllw pslld psllq psrlw psrld psrlq psraw psrad pshufb phaddw phaddd phsubw phsubd
    pabsb pabsw pabsd psignb psignw psignd pmaddubsw pmulhrsw pcmpeqq pcmpgtq pmaxsb pmaxsd
    pmaxuw pmaxud pminsb pminsd pminuw pminud pmulld pmuldq packusdw
""".split()
ONLY_SSE = "phaddsw phsubsw phminposuw".split()
UNARY = """
    pmovsxbw pmovsxbd pmovsxbq pmovsxwd pmovsxwq pmovsxdq pmovzxbw pmovzxbd pmovzxbq pmovzxwd
    pmovzxwq pmovzxdq
""".split()
BITWISE = (
    "andps andpd andnps andnpd orps orpd xorps xorpd unpcklps unpcklpd unpckhps unpckhpd".split()
)


def list_vector_forms():
    """The same for XMM0, XMM1 and XMM2, or YMM."""
    for name in VECTOR + ["phaddsw", "phsubsw", "phminposuw"] + BITWISE:
        yield "%s %%xmm1, %%xmm0" % name
    for name in VECTOR + BITWISE:
        if name in ("pabsb", "pabsw", "pabsd"):
            yield "v%s %%xmm1, %%xmm0" % name
            yield "v%s %%ymm1, %%ymm0" % name
            continue
        yield "v%s %%xmm1, %%xmm2, %%xmm0" % name
        shifts = name[:4] in ("psll", "psrl", "psra")
        yield "v%s %%%s1, %%ymm2, %%ymm0" % (name, "xmm" if shifts else "ymm")
    for name in ("paddd", "pxor", "pcmpeqb", "pshufb", "punpcklbw", "pand"):
        yield "%s (%%rdi), %%xmm0" % name
        yield "v%s (%%rdi), %%ymm2, %%ymm0" % name
    for name in UNARY:
        yield "%s %%xmm1, %%xmm0" % name
        yield "v%s %%xmm1, %%ymm0" % name
    for name in ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad"):
        for number in (1, 15, 64):
            yield "%s $%d, %%xmm0" % (name, number)
            yield "v%s $%d, %%ymm1, %%ymm0" % (name, number)
    for name in ("pslldq", "psrldq"):
        for number in (3, 8, 16):
            yield "%s $%d, %%xmm0" % (name, number)
            yield "v%s $%d, %%ymm1, %%ymm0" % (name, number)
    for name in ("pshufd", "pshuflw", "pshufhw"):
        yield "%s $0x1b, %%xmm1, %%xmm0" % name
        yield "v%s $0x93, %%ymm1, %%ymm0" % name
    for name in ("shufps", "shufpd", "palignr", "pblendw", "blendps", "blendpd", "mpsadbw"):
        yield "%s $6, %%xmm1, %%xmm0" % name
        yield "v%s $9, %%ymm1, %%ymm2, %%ymm0" % name
    for size in ("b", "w", "d", "q"):
        register = "%rcx" if size == "q" else "%ecx"
        yield "pinsr%s $1, %s, %%xmm0" % (size, register)
        yield "pextr%s $1, %%xmm1, %s" % (size, register)
        yield "vpbroadcast%s %%xmm1, %%ymm0" % size
    for name in ("movd %ecx, %xmm0", "movd %xmm1, %ecx", "movq %rcx, %xmm0", "movq %xmm1, %rcx"):
        yield name
        yield "v" + name
    for name in ("movdqa", "movdqu", "movaps", "movups", "movapd", "movupd", "lddqu"):
        if name != "lddqu":
            yield "%s %%xmm1, %%xmm0" % name
            yield "v%s %%ymm1, %%ymm0" % name
            yield "%s %%xmm1, (%%rdi)" % name
            yield "v%s %%ymm1, (%%rdi)" % name
            yield "v%s %%xmm1, %%xmm0" % name
        yield "%s (%%rdi), %%xmm0" % name
        yield "v%s (%%rdi), %%ymm0" % name
    for name in ("movss", "movsd"):
        yield "%s %%xmm1, %%xmm0" % name
        yield "%s (%%rdi), %%xmm0" % name
        yield "%s %%xmm1, (%%rdi)" % name
        yield "v%s %%xmm1, %%xmm2, %%xmm0" % name
        yield "v%s (%%rdi), %%xmm0" % name
    for name in ("movlps", "movhps", "movlpd", "movhpd"):
        yield "%s (%%rdi), %%xmm0" % name
        yield "%s %%xmm1, (%%rdi)" % name
        yield "v%s (%%rdi), %%xmm1, %%xmm0" % name
    for name in ("movhlps", "movlhps"):
        yield "%s %%xmm1, %%xmm0" % name
        yield "v%s %%xmm1, %%xmm2, %%xmm0" % name
    yield "movq %xmm1, %xmm0"
    yield "vmovq %xmm1, %xmm0"
    yield "movq (%rdi), %xmm0"
    yield "movq %xmm1, (%rdi)"
    yield "movddup %xmm1, %xmm0"
    yield "movshdup %xmm1, %xmm0"
    yield "movsldup %xmm1, %xmm0"
    for name in ("pmovmskb", "movmskps", "movmskpd"):
        yield "%s %%xmm1, %%ecx" % name
        yield "v%s %%ymm1, %%ecx" % name
    for name in ("ptest",):
        yield "%s %%xmm1, %%xmm0" % name
        yield "v%s %%ymm1, %%ymm0" % name
    for name in ("pblendvb", "blendvps", "blendvpd"):
        yield "%s %%xmm0, %%xmm1, %%xmm2" % name
        yield "v%s %%ymm0, %%ymm1, %%ymm2, %%ymm0" % name
    for name in ("vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd"):
        yield "%s %%xmm1, %%xmm2, %%xmm0" % name
        yield "%s %%ymm1, %%ymm2, %%ymm0" % name
    yield "vpermq $0x4e, %ymm1, %ymm0"
    yield "vpermd %ymm1, %ymm2, %ymm0"
    yield "vperm2i128 $0x21, %ymm1, %ymm2, %ymm0"
    yield "vperm2f128 $0x31, %ymm1, %ymm2, %ymm0"
    yield "vinserti128 $1, %xmm1, %ymm2, %ymm0"
    yield "vinsertf128 $0, %xmm1, %ymm2, %ymm0"
    yield "vextracti128 $1, %ymm1, %xmm0"
    yield "vextractf128 $1, %ymm1, %xmm0"
    yield "vpblendd $0xa5, %ymm1, %ymm2, %ymm0"
    yield "vbroadcastss %xmm1, %ymm0"
    yield "vbroadcastsd %xmm1, %ymm0"
    yield "vbroadcasti128 (%rdi), %ymm0"
    yield "vzeroupper"
    yield "vzeroall"
    yield "pcmpeqd %xmm0, %xmm0"
    yield "vpxor %xmm0, %xmm0, %xmm0"
    yield "pclmulqdq $0, %xmm1, %xmm0"
    yield "pclmulqdq $0x11, %xmm1, %xmm0"
    for name in ("aesenc", "aesenclast", "aesdec", "aesdeclast", "aesimc"):
        yield "%s %%xmm1, %%xmm0" % name
    yield "aeskeygenassist $1, %xmm1, %xmm0"
    for name in ("sha1nexte", "sha1msg1", "sha1msg2", "sha256msg1", "sha256msg2"):
        yield "%s %%xmm1, %%xmm0" % name
    yield "sha1rnds4 $1, %xmm1, %xmm0"
    yield "sha256rnds2 %xmm0, %xmm1, %xmm2"
    for name in ("pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm"):
        yield "%s $0x0c, %%xmm1, %%xmm0" % name
    # Numbers with a fraction. The processor rounds to the nearest one.
    for name in "add sub mul div min max sqrt".split():
        for suffix in ("ss", "sd", "ps", "pd"):
            yield "%s%s %%xmm1, %%xmm0" % (name, suffix)
            if name != "sqrt":
                yield "v%s%s %%xmm1, %%xmm2, %%xmm0" % (name, suffix)
            if suffix[0] == "p" and name != "sqrt":
                yield "v%s%s %%ymm1, %%ymm2, %%ymm0" % (name, suffix)
    for suffix in ("ss", "sd"):
        for name in ("comi", "ucomi"):
            yield "%s%s %%xmm1, %%xmm0" % (name, suffix)
        for number in range(8):
            yield "cmp%s $%d, %%xmm1, %%xmm0" % (suffix, number)
        yield "cvtsi2%sl %%ecx, %%xmm0" % suffix
        yield "cvtsi2%sq %%rcx, %%xmm0" % suffix
        yield "cvtt%s2si %%xmm1, %%ecx" % suffix
        yield "cvtt%s2si %%xmm1, %%rcx" % suffix
        yield "cvt%s2si %%xmm1, %%rcx" % suffix
        yield "round%s $1, %%xmm1, %%xmm0" % suffix
    for name in "cvtss2sd cvtsd2ss cvtdq2ps cvtdq2pd cvtps2dq cvttps2dq cvtpd2dq".split():
        yield "%s %%xmm1, %%xmm0" % name
    for number in (0, 1, 2, 4):
        yield "cmpps $%d, %%xmm1, %%xmm0" % number
        yield "cmppd $%d, %%xmm1, %%xmm0" % number


VECTORS = [
    (0x0000000000000000, 0x0000000000000000),
    (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
    (0x7FFF80007F80FF01, 0x80007FFF01FF807F),
    (0x0123456789ABCDEF, 0xFEDCBA9876543210),
    (0x0000000000000007, 0x000000000000000F),
    (0x3FF0000000000000, 0xC000000000000000),
    (0x3F800000C0200000, 0x40490FDB3EAAAAAB),
    (0x8000000080000000, 0x7FFFFFFF7FFFFFFF),
]

HEAD = """\
# Written by tests/symbolic_instructions.py.
    .text
    .globl _start
_start:
    # The number of arguments, with the name of the program.
    movq (%rsp), %r14
    leaq integers(%rip), %r12
integer_form:
    movq (%r12), %r13
    testq %r13, %r13
    jz vector_forms
    leaq numbers(%rip), %rbx
first_number:
    leaq numbers(%rip), %rbp
second_number:
    leaq place(%rip), %rdi
    movq (%rbx), %rcx
    movq (%rbp), %rdx
    movq %rcx, (%rdi)
    movq %rdx, 8(%rdi)
    movq %rdx, 32(%rdi)
    movq %rcx, 40(%rdi)
    movq 8(%rbx), %r8
    # For CMPXCHG, both numbers are equal in half of the calls.
    movq %rbx, %rax
    xorq %rbp, %rax
    shrq $3, %rax
    andl $1, %eax
    movq (%rbx,%rax,8), %rax
    # All flags take turns.
    movl %edx, %esi
    shll $3, %esi
    xorl %ecx, %esi
    andl $0x8d5, %esi
    orl $0x202, %esi
    pushq %rsi
    popfq
    call *%r13
    call write_state
    addq $8, %rbp
    leaq numbers_end(%rip), %rax
    cmpq %rax, %rbp
    jb second_number
    addq $8, %rbx
    cmpq %rax, %rbx
    jb first_number
    addq $8, %r12
    jmp integer_form

vector_forms:
    leaq vectors(%rip), %r12
vector_form:
    movq (%r12), %r13
    testq %r13, %r13
    jz next_table
    leaq values(%rip), %rbx
first_value:
    leaq values(%rip), %rbp
second_value:
    leaq place(%rip), %rdi
    vmovdqu (%rbx), %ymm0
    vmovdqu (%rbp), %ymm1
    vmovdqu 16(%rbx), %ymm2
    vmovdqu %ymm1, (%rdi)
    vmovdqu %ymm0, 32(%rdi)
    movq (%rbx), %rcx
    movl $7, %eax
    movl $9, %edx
    xorl %esi, %esi
    call *%r13
    call write_state
    addq $16, %rbp
    leaq values_end(%rip), %rax
    cmpq %rax, %rbp
    jb second_value
    addq $16, %rbx
    cmpq %rax, %rbx
    jb first_value
    addq $8, %r12
    jmp vector_form
next_table:
    leaq x87(%rip), %rax
    cmpq %rax, %r12
    jae finish
    movq %rax, %r12
    jmp vector_form
finish:
    movl $60, %eax
    xorl %edi, %edi
    syscall
    hlt

    .type write_state, @function
write_state:
    pushfq
    cmpq $1, %r14
    je no_state
    movq %rax, state+8(%rip)
    movq %rcx, state+16(%rip)
    movq %rdx, state+24(%rip)
    movq %rsi, state+32(%rip)
    movq %rdi, state+40(%rip)
    movq %r8, state+48(%rip)
    movq (%rsp), %rax
    movq %rax, state+56(%rip)
    movq %r12, state(%rip)
    vmovdqu %ymm0, state+64(%rip)
    vmovdqu %ymm2, state+96(%rip)
    vmovdqu place(%rip), %ymm0
    vmovdqu %ymm0, state+128(%rip)
    vmovdqu place+32(%rip), %ymm0
    vmovdqu %ymm0, state+160(%rip)
    movq %rbx, state+192(%rip)
    movq %rbp, state+200(%rip)
    cld
    movl $1, %eax
    movl $1, %edi
    leaq state(%rip), %rsi
    movl $256, %edx
    syscall
no_state:
    popfq
    ret
    .size write_state, . - write_state
"""

FIELDS = "rax rcx rdx rsi rdi r8 flags".split()
FLAGS = {0: "cf", 2: "pf", 4: "af", 6: "zf", 7: "sf", 10: "df", 11: "of"}


def list_x87_forms():
    """The same for memory at (RDI). Each one leaves the registers of x87 empty."""
    for load, store in (
        ("flds", "fstps"),
        ("fldl", "fstpl"),
        ("fldt", "fstpt"),
        ("filds", "fistps"),
        ("fildl", "fistpl"),
        ("fildll", "fistpll"),
        ("filds", "fisttps"),
        ("fildl", "fisttpl"),
        ("fildll", "fisttpll"),
    ):
        yield "%s (%%rdi); %s 32(%%rdi)" % (load, store)
    for name in "fldz fld1 fldpi fldl2e fldl2t fldlg2 fldln2".split():
        yield "%s; fstpt 32(%%rdi)" % name
    for store in "fsts fstl fists fistl".split():
        yield "fld1; %s 32(%%rdi); fstp %%st(0)" % store
    yield "fildll (%rdi); fbstp 32(%rdi); fbld 32(%rdi); fistpll 48(%rdi)"
    for name in "fadd fsub fsubr fmul fdiv fdivr".split():
        for letter in "sl":
            yield "fld1; %s%s (%%rdi); fstpt 32(%%rdi)" % (name, letter)
            yield "fld1; fi%s%s (%%rdi); fstpt 32(%%rdi)" % (name[1:], letter)
        yield "fldt (%%rdi); fldpi; %s %%st(1), %%st; fstpt 32(%%rdi); fstp %%st(0)" % name
        yield "fldt (%%rdi); fldpi; %sp; fstpt 32(%%rdi)" % name
    for name in "fabs fchs fsqrt frndint fxam".split():
        yield "fldl (%%rdi); %s; fstpt 32(%%rdi)" % name
    for name in "fscale fprem fprem1 fxch".split():
        yield "fld1; fldl (%%rdi); %s; fstpt 32(%%rdi); fstpt 48(%%rdi)" % name
    for name in "fcomi fucomi fcomip fucomip".split():
        pops = "fstp %st(0)" if name.endswith("p") else "fstp %st(0); fstp %st(0)"
        yield "fldl (%%rdi); fld1; %s %%st(1), %%st; %s" % (name, pops)
    for name in "fcoms fcoml ficoms ficoml fcomps fcompl".split():
        pops = "" if name in ("fcomps", "fcompl") else "; fstp %st(0)"
        yield "fld1; %s (%%rdi); fnstsw %%ax%s" % (name, pops)
    for name in "ftst fxam".split():
        yield "fldl (%%rdi); %s; fnstsw %%ax; sahf; fstp %%st(0)" % name
    yield "fldl (%rdi); fld1; fucom %st(1); fnstsw %ax; sahf; fstp %st(0); fstp %st(0)"
    for name in "fcompp fucompp".split():
        yield "fldl (%%rdi); fld1; %s; fnstsw %%ax; sahf" % name
    for name in "fsin fcos f2xm1".split():
        yield "fldl (%%rdi); %s; fstpt 32(%%rdi)" % name
    for name in "fsincos fptan fxtract".split():
        yield "fldl (%%rdi); %s; fstpt 32(%%rdi); fstpt 48(%%rdi)" % name
    for name in "fpatan fyl2x fyl2xp1".split():
        yield "fldl (%%rdi); fld1; %s; fstpt 32(%%rdi)" % name
    yield "fld1; fldpi; fincstp; fstps 32(%rdi); fdecstp; fdecstp; fstps 40(%rdi); fninit"
    yield "fld1; ffree %st(0); fincstp; fnclex"
    for name in "b e be u nb ne nbe nu".split():
        yield "fld1; fldz; cmpl $1, (%%rdi); fcmov%s %%st(1), %%st; fstps 32(%%rdi); fstp %%st(0)" % (
            name
        )
    yield "fnstcw 32(%rdi); fldcw 32(%rdi)"
    yield "fnstcw 32(%rdi); orw $0xc00, 32(%rdi); fldcw 32(%rdi); fldl (%rdi); fistpl 40(%rdi); fninit"
    yield "fnstsw 32(%rdi)"
    yield "fnstsw %ax"
    yield "fld1; fnstenv 32(%rdi); fldenv 32(%rdi); fstps 64(%rdi)"
    yield "fld1; fnsave 64(%rdi); frstor 64(%rdi); fstps 32(%rdi)"
    # The status word is known in these.
    yield "fninit; fnstsw %ax"
    yield "fninit; fnstenv 32(%rdi)"
    yield "fninit; .byte 0x66; fnstenv 32(%rdi)"
    yield "fninit; fnsave 64(%rdi); fnstsw %ax"
    yield "fninit; .byte 0x66; fnsave 64(%rdi); fnstsw %ax"
    # An exception that is not masked any more shows in the status word.
    pending = (
        "fninit; fnstenv 32(%rdi); movw $1, 36(%rdi); fldenv 32(%rdi); "
        "movw $0x37e, 64(%rdi); fldcw 64(%rdi); fnstsw %ax; "
    )
    yield pending + "fnclex; fnstsw 32(%rdi); fninit"
    yield pending + "fnstenv 32(%rdi); fnstsw 32(%rdi); fnclex; fninit"
    for prefix, status in (("", 36), (".byte 0x66; ", 34)):
        yield (
            "fninit; %sfnstenv 32(%%rdi); movw $0x4781, %d(%%rdi); %sfldenv 32(%%rdi); "
            "fnstsw %%ax; fnclex; fnstsw 32(%%rdi); fninit" % (prefix, status, prefix)
        )
        yield (
            "fninit; %sfnsave 64(%%rdi); movw $0x4781, %d(%%rdi); %sfrstor 64(%%rdi); "
            "fnstsw %%ax; fnclex; fnstsw 32(%%rdi); fninit" % (prefix, status + 32, prefix)
        )
    yield "fld1; fxsave 192(%rdi); fninit; fxrstor 192(%rdi); fstps 32(%rdi)"
    yield "stmxcsr 32(%rdi); ldmxcsr 32(%rdi)"
    yield "movdq2q %xmm1, %mm1; movq (%rdi), %mm2; paddb %mm1, %mm2; movq %mm2, 32(%rdi); emms"


def list_tables():
    return {
        "integers": list(list_integer_forms()),
        "vectors": list(list_vector_forms()),
        "x87": list(list_x87_forms()),
    }


def compare(first, second):
    """Print for each form in which places the results of two runs differ."""
    tables = list_tables()
    # Each table ends with a zero.
    names = [name for forms in tables.values() for name in forms + ["the end"]]
    data = [open(name, "rb").read() for name in (first, second)]
    if len(data[0]) != len(data[1]) or not data[0]:
        sys.exit("the runs have %d and %d bytes" % (len(data[0]), len(data[1])))
    start = struct.unpack_from("<Q", data[0])[0]
    differences = collections.defaultdict(collections.Counter)
    examples = {}
    for at in range(0, len(data[0]), 256):
        states = [part[at : at + 256] for part in data]
        if states[0] == states[1]:
            continue
        numbers = [struct.unpack("<32Q", state) for state in states]
        form = names[(numbers[0][0] - start) // 8]
        found = []
        for number in range(32):
            one, other = numbers[0][number], numbers[1][number]
            if one == other:
                continue
            if number == 7:
                found += [name for bit, name in FLAGS.items() if (one ^ other) >> bit & 1]
            else:
                found.append(FIELDS[number - 1] if number < 8 else "byte %d" % (number * 8))
        for place in found:
            differences[form][place] += 1
        examples.setdefault(form, [" ".join("%x" % n for n in state) for state in numbers])
    for form, places in differences.items():
        print("%s: %s" % (form, dict(places)))
        if "--verbose" in sys.argv:
            print("  " + "\\n  ".join(examples[form]))
    print("%d of %d forms differ" % (len(differences), len(names) - len(tables)))


def main():
    if "--compare" in sys.argv:
        compare(*[argument for argument in sys.argv[1:] if not argument.startswith("--")])
        return
    print(HEAD)
    tables = list_tables()
    for table, forms in tables.items():
        for number, form in enumerate(forms):
            print("    .globl %s_%d" % (table, number))
            print("    .type %s_%d, @function" % (table, number))
            print("%s_%d:" % (table, number))
            for line in form.split("; "):
                print("    " + line)
            print("    ret")
            print("    .size %s_%d, . - %s_%d" % (table, number, table, number))
    print("    .data")
    for table, forms in tables.items():
        print("    .balign 8\n%s:" % table)
        for number in range(len(forms)):
            print("    .quad %s_%d" % (table, number))
        print("    .quad 0")
    print("numbers:")
    for number in NUMBERS:
        print("    .quad %#x" % number)
    # One more, because the driver reads the next number, too.
    print("numbers_end:\n    .quad 0x5555555555555555, 0")
    print("    .balign 32\nvalues:")
    for low, high in VECTORS:
        print("    .quad %#x, %#x" % (low, high))
    print("values_end:\n    .quad 0x1111111122222222, 0x3333333344444444, 5, 6, 7, 8")
    # Some forms use what is before it.
    print("    .balign 64\n    .zero 64\nplace:\n    .zero 704\nstate:\n    .zero 256")
    print('    .section .note.GNU-stack,"",@progbits')


if __name__ == "__main__":
    main()
