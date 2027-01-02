/*
 * Functions with the registers of x87, which no recording has. Built and recorded with
 *
 *   clang --target=x86_64-linux-gnu -O1 -ffreestanding -fno-stack-protector -nostdlib
 *         -static -fuse-ld=lld -Wl,--build-id=sha1 -o x87 x87.c
 *   env -i rax-user --record x87-standard.rxt ./x87 a b
 *   env -i rax-user --record x87-full.rxt --record-profile full ./x87 a b
 */
#define SEPARATE __attribute__((noinline))

static long call_system(long number, long first, long second, long third)
{
    long result;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(number), "D"(first), "S"(second), "d"(third)
                     : "rcx", "r11", "memory");
    return result;
}

volatile long double stored[2];
volatile int marker;

/* The last six bytes of each element of `stored` stay as they are. */
SEPARATE long average(const int *values, int count)
{
    long double sum = 0;
    for (int at = 0; at < count; ++at)
        sum += values[at];
    stored[0] = sum;
    return (long)(sum / count) + count;
}

/* The result is in ST(0). */
SEPARATE long double half(long double value)
{
    marker = 2;
    return value / 2;
}
SEPARATE int keep_half(int value)
{
    stored[1] = half(value);
    return marker;
}

/* C0, C2 and C3 after a comparison: 0x100 for less, 0x4000 for equal. */
SEPARATE int order(const int *values)
{
    unsigned short status;
    __asm__ volatile("fildl 4(%1); fildl (%1); fcompp; fnstsw %0"
                     : "=a"(status)
                     : "r"(values)
                     : "st", "st(1)");
    return status & 0x4500;
}

/* The status word is known after FNINIT. */
SEPARATE int reset(void)
{
    unsigned short status;
    __asm__ volatile("fninit; fnstsw %0" : "=a"(status));
    return status;
}

/* 7 when twice the value is larger than the limit, and otherwise 3. */
SEPARATE int is_larger(double value, double limit) { return value * 2 > limit ? 7 : 3; }

void run(long *stack)
{
    static int values[] = {1, 2, 3, 4, 10};
    const int count = (int)*stack;
    long result = average(values, count + 2) + keep_half(count);
    result += order(values) + order(values + count) + reset();
    call_system(231, result + is_larger((double)count, 3.5), 0, 0);
}

__attribute__((naked)) void _start(void) { __asm__("mov %rsp, %rdi; and $-16, %rsp; call run"); }
