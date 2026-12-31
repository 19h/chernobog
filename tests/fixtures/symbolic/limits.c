/*
 * Functions that Hex-Rays refuses as a whole, for tests/symbolic_acceptance.py.
 *
 *     gcc -O1 -fno-omit-frame-pointer -o limits limits.c
 *
 * It accepts neither more than 64 KB of code, unless the user changes that, nor a frame of 100 MB.
 */
#include <stdio.h>

#define ONE(n)                                                                                     \
    if (x % (n + 3) == 1)                                                                          \
        y = y * 31 + n;                                                                            \
    else                                                                                           \
        x ^= y >> 3;
#define EIGHT(n) ONE(n) ONE(n + 1) ONE(n + 2) ONE(n + 3) ONE(n + 4) ONE(n + 5) ONE(n + 6) ONE(n + 7)
#define BLOCK(n)                                                                                   \
    EIGHT(n)                                                                                       \
    EIGHT(n + 10)                                                                                  \
    EIGHT(n + 20) EIGHT(n + 30) EIGHT(n + 40) EIGHT(n + 50) EIGHT(n + 60) EIGHT(n + 70)
#define MANY(n) BLOCK(n) BLOCK(n + 100) BLOCK(n + 200) BLOCK(n + 300) BLOCK(n + 400) BLOCK(n + 500)

/* For every n above: y * 31 + n when x is 1 modulo n + 3, or else x ^ y >> 3. */
__attribute__((noinline)) unsigned large(unsigned x, unsigned y)
{
    MANY(0)
    MANY(1000)
    MANY(2000)
    MANY(3000)
    MANY(4000)
    MANY(5000)
    MANY(6000)
    return x + y;
}

/* x + 0x6400018. */
__attribute__((noinline)) unsigned long deep(unsigned long x)
{
    unsigned long low;
    unsigned char *here = __builtin_frame_address(0);
    __asm__("lea -0x6400018(%%rbp), %0" : "=r"(low));
    return (unsigned long)here - low + x;
}

int main(int argc, char **argv)
{
    (void)argv;
    printf("%u %lu\n", large((unsigned)argc, 7), deep(1));
    return 0;
}
