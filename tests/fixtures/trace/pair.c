/*
 * The program of pair-a.rxt and pair-b.rxt. Other arguments give other loops, branches,
 * calls, results, texts and contents of memory. Built and recorded with
 *
 *   clang --target=x86_64-linux-gnu -O1 -ffreestanding -fno-stack-protector -nostdlib
 *         -static -fuse-ld=lld -Wl,--build-id=sha1 -o pair pair.c
 *   env -i rax-user --record pair-a.rxt pair "first text" abc ""
 *   env -i rax-user --record pair-b.rxt pair "another text" abc de fgh
 *   env -i rax-user --record pair-part.rxt --record-range 0x2011d8:0x2011e0
 *       --record-range 0x201200:0x201340 pair "another text" abc de fgh
 *
 * A recording has the environment of its program, which must not get into this
 * repository.
 */
#define SEPARATE __attribute__((noinline))

/* How often each result came, and a text that is made anew for every argument. */
static int results[3];
static char message[64];

static long call_system(long number, long first, long second, long third)
{
    long result;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(number), "D"(first), "S"(second), "d"(third)
                     : "rcx", "r11", "memory");
    return result;
}

SEPARATE int add(int sum, int value) { return sum + value; }
SEPARATE int mix(int sum, int value) { return sum * 5 ^ value; }

SEPARATE int measure(const char *text)
{
    int count = 0;
    while (((volatile const char *)text)[count])
        ++count;
    return count;
}

/* Calls one of two functions for each character. */
SEPARATE int process(const char *buffer, int count)
{
    int sum = 0;
    for (int at = 0; at < count; ++at)
    {
        int (*volatile step)(int, int) = buffer[at] & 1 ? add : mix;
        sum = step(sum, buffer[at]);
    }
    return sum;
}

SEPARATE int inspect(const char *buffer)
{
    int count = measure(buffer);
    int result = 0;
    if (count > 10)
        result = 2;
    else if (count > 0)
        result = process(buffer, count) & 1;
    results[result]++;
    return result;
}

SEPARATE void report(const char *text, int result)
{
    volatile char *place = message;
    for (const char *from = "text "; *from; ++from)
        *place++ = *from;
    while (*text)
        *place++ = *text++;
    *place++ = ' ';
    *place++ = (char)('0' + result);
    *place++ = '\n';
    *place = 0;
    call_system(1, 1, (long)message, place - message);
}

__attribute__((used)) void run(long *stack)
{
    char **arguments = (char **)(stack + 1);
    int sum = 0;
    for (long at = 1; at < stack[0]; ++at)
    {
        int result = inspect(arguments[at]);
        report(arguments[at], result);
        sum += result;
    }
    call_system(231, sum, 0, 0);
}

__asm__(".globl _start\n_start:\n  mov %rsp, %rdi\n  and $-16, %rsp\n  call run\n  hlt\n");
