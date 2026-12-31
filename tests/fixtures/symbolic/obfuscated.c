/* Functions with a known meaning, written in an obfuscated way.
 *
 * gcc -O0 -static -no-pie -fno-stack-protector -fcf-protection=none obfuscated.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define KEEP __attribute__((noinline, noclone, used))

volatile uint32_t opaque_x = 7;
volatile uint32_t bias; /* a setting: zero in most runs */

/* x + y for one kind, x * 3 + 2 - 2 * (x & 1) for two others, else (x ^ y) + bias. */
KEEP uint32_t mixed(uint32_t x, uint32_t y, uint32_t kind)
{
    uint32_t result;
    uint32_t junk = opaque_x;
    if (((junk * (junk + 1)) & 1) == 0) /* always true */
    {
        if (((kind ^ 0x5a) - 0x5a + 2 * (~kind & 0x5a)) == 3) /* kind == 0xffffff97 */
            result = (x ^ y) + 2 * (x & y);
        else if ((kind | 0x80000000u) == 0xdeadbeefu)
            result = (x | 1) + (x & ~1u) + (x & 1) * 2 + (x | 0) - (x & 1) + 1 - 1 + (~x & 1);
        else
            result = (x | y) - (x & y) + bias;
    }
    else
        result = x * junk - y;
    return result ^ 0x1234u ^ 0x1234u;
}

/* For each byte: h = (h ^ byte) * 16777619. */
KEEP uint32_t digest(const uint8_t *data, uint32_t size)
{
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < size; ++i)
    {
        uint32_t b = data[i];
        h = (h | b) - (h & b);
        h = h * 16777619u;
    }
    return h;
}

/* (a > b ? a - b : b * 2) + 5, flattened. */
KEEP uint32_t flat(uint32_t a, uint32_t b)
{
    volatile uint32_t state = 0x1b873593u;
    uint32_t r = 0;
    for (;;)
    {
        switch (state)
        {
        case 0x1b873593u:
            state = a > b ? 0xcc9e2d51u : 0x85ebca6bu;
            break;
        case 0xcc9e2d51u:
            r = (a ^ ~b) + 2 * (a | b) - 2 * b + 1 + (b - (a | b)) + (b - (~a & b)) - (a & b);
            r = a + ~b + 1;
            state = 0xc2b2ae35u;
            break;
        case 0x85ebca6bu:
            r = (b << 2) - (b | b) - (b & b);
            state = 0xc2b2ae35u;
            break;
        case 0xc2b2ae35u:
            r = (r ^ 5) + 2 * (r & 5);
            state = 0xe6546b64u;
            break;
        case 0xe6546b64u:
            return r;
        }
    }
}

int main(int argc, char **argv)
{
    uint32_t a = argc > 1 ? strtoul(argv[1], 0, 0) : 9;
    uint32_t b = argc > 2 ? strtoul(argv[2], 0, 0) : 4;
    uint32_t kind = argc > 3 ? strtoul(argv[3], 0, 0) : 3;
    uint32_t size = argc > 4 ? strtoul(argv[4], 0, 0) : 16;
    bias = argc > 5 ? strtoul(argv[5], 0, 0) : 0;
    uint8_t *data = malloc(size + 1);
    for (uint32_t i = 0; i < size; ++i)
        data[i] = (uint8_t)(i * 7 + a);
    printf("%u %u %u\n", mixed(a, b, kind), digest(data, size), flat(a, b));
    free(data);
    return 0;
}
