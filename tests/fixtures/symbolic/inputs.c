/*
 * Functions with parameters on the stack, and with data that another function changes before
 * they read it. Built and recorded with
 *
 *   clang --target=x86_64-linux-gnu -O1 -ffreestanding -fno-stack-protector -nostdlib
 *         -static -fuse-ld=lld -Wl,--build-id=sha1 -o inputs inputs.c
 *   env -i rax-user --record inputs-a.rxt ./inputs
 */
#include <stdint.h>

#define KEEP __attribute__((noinline, used))

volatile uint32_t setting = 1;

/* g * 3 + h. The caller leaves both of them on the stack. */
KEEP uint32_t add_last(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f,
                       uint32_t g, uint32_t h)
{
    return g * 3 + h;
}

KEEP void change(uint32_t value) { setting = value; }

/* value + 1, whatever the setting was before. */
KEEP uint32_t read_later(uint32_t value)
{
    change(value);
    return setting + 1;
}

/* setting * 2, and the setting is `value` afterwards. */
KEEP uint32_t exchange(uint32_t value)
{
    uint32_t before = setting;
    change(value);
    return before * 2;
}

__attribute__((used, noreturn)) void run(void)
{
    uint32_t sum = add_last(1, 2, 3, 4, 5, 6, 7, 8) + add_last(1, 2, 3, 4, 5, 6, 9, 8);
    sum += read_later(2) + read_later(2) + read_later(5);
    sum += exchange(5) + exchange(3) + exchange(3);
    for (;;)
        __asm__ volatile("syscall" : : "a"(231L), "D"((long)(sum & 127)) : "rcx", "r11");
}

__asm__(".globl _start\n_start:\n  and $-16, %rsp\n  call run\n  hlt\n");
