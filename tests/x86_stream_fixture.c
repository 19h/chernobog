// System V AMD64 ELF, GCC -O0 -fno-stack-protector. The two bytes before
// each MOV EAX are also the opening of a MOVABS ending at the same join.
#define FUNCTION(name, code)                                                                       \
    __attribute__((noinline, naked)) void name(void)                                               \
    {                                                                                              \
        __asm__ volatile(code "\nret\n.globl " #name "_stop\n" #name "_stop:\n");                  \
    }
#define FORK ".byte 0x75, 2, 0x48, 0xb8, 0xb8, 42, 0, 0, 0, 0x90, 0x90, 0x90\n"
#define OPEN "test %edi, %edi\n" FORK
#define BASE "lea 48(%rdx), %r9\nmovl $23, -12(%r9)\n"
#define CHECK "mov 36(%rdx), %eax\ntest %eax,%eax\n" FORK

FUNCTION(stream_pair, BASE CHECK OPEN)
FUNCTION(stream_open, OPEN)
// Discover the long form before the short one by following the taken arm first.
FUNCTION(
    stream_reverse,
    "test %edi,%edi\n.byte 0x75, 2, 0xeb, 2, 0x48, 0xb8, 0xb8, 42, 0, 0, 0, 0x90, 0x90, 0x90\n")
FUNCTION(stream_alias, BASE "movl $0, (%rsi)\n" CHECK)
FUNCTION(stream_volatile, BASE CHECK)
FUNCTION(stream_call, BASE "call *%rsi\n" CHECK)
FUNCTION(stream_overlap, BASE "movb $0, -12(%r9)\n" CHECK)
FUNCTION(stream_clobber, BASE "movb $1, %dl\n" CHECK)
FUNCTION(stream_indirect, BASE CHECK "jmp *%rsi\n")
FUNCTION(stream_loop, "1: test %edi, %edi\njne 1b\n" BASE CHECK)
FUNCTION(stream_large, ".rept 4096\nnop\n.endr\n")

// A taken unsigned >= after comparing the reloaded low constant implies
// clear SF. An intervening flag writer or a high constant invalidates it.
#define PATH(value, gap)                                                                           \
    "movl $" value ", 40(%rdx)\nmov 40(%rdx), %eax\ncmp %esi,%eax\njae 1f\nret\n1:\n" gap          \
    "jns 2f\nmov $33, %eax\nret\n2:\nmov $45, %eax\n"
FUNCTION(stream_path, PATH("73", "mov $4, %esi\n"))
FUNCTION(stream_high, PATH("0x80000022", "mov $4, %esi\n"))
FUNCTION(stream_flags, PATH("73", "test %edi, %edi\n"))

int main(void) { return 0; }
