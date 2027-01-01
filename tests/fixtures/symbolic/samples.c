/* Functions with a known meaning. tests/symbolic_sample_tests.cpp proves that their models say
 * the same. README.md tells how the programs, the steps of their functions, and the recordings
 * were made.
 */
#include <stdint.h>

#define KEEP __attribute__((noinline, used))

static long call_system(long number, long first, long second, long third)
{
    long result;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(number), "D"(first), "S"(second), "d"(third)
                     : "rcx", "r11", "memory");
    return result;
}

/* A setting that is zero in every recorded run. */
volatile uint32_t setting;
KEEP uint32_t add_setting(uint32_t x) { return x + setting; }

/* One input of 2^64 has the other result. No run uses it. */
KEEP uint32_t find_secret(uint64_t x) { return x * 3 == 0x36b1f58a9cull ? 7 : 1; }

/* The condition never holds, because one of two numbers that follow each other is even. */
volatile uint32_t opaque = 7;
KEEP uint32_t add_opaque(uint32_t a, uint32_t b)
{
    uint32_t x = opaque;
    return (x * (x + 1)) & 1 ? a * b : a + b;
}

/* For each byte: h = (h ^ byte) * 16777619. */
KEEP uint32_t digest(const uint8_t *data, uint32_t size)
{
    uint32_t h = 2166136261u;
    for (uint32_t at = 0; at < size; ++at)
        h = (h ^ data[at]) * 16777619u;
    return h;
}

KEEP uint32_t sum_matrix(const uint32_t *matrix, uint32_t rows, uint32_t columns)
{
    uint32_t sum = 0;
    for (uint32_t row = 0; row < rows; ++row)
        for (uint32_t column = 0; column < columns; ++column)
            sum += matrix[(uint64_t)row * columns + column];
    return sum;
}

KEEP void sort(int32_t *values, uint32_t count)
{
    for (uint32_t end = count; end > 1; --end)
        for (uint32_t at = 1; at < end; ++at)
            if (values[at - 1] > values[at])
            {
                int32_t value = values[at];
                values[at] = values[at - 1];
                values[at - 1] = value;
            }
}

KEEP void multiply(uint32_t *to, const uint32_t *a, const uint32_t *b, uint32_t size)
{
    for (uint32_t row = 0; row < size; ++row)
        for (uint32_t column = 0; column < size; ++column)
        {
            uint32_t sum = 0;
            for (uint32_t at = 0; at < size; ++at)
                sum += a[row * size + at] * b[at * size + column];
            to[row * size + column] = sum;
        }
}

KEEP void copy(uint8_t *to, const uint8_t *from, uint64_t size)
{
    for (uint64_t at = 0; at < size; ++at)
        to[at] = from[at];
}

KEEP uint64_t factorial(uint64_t n) { return n < 2 ? 1 : n * factorial(n - 1); }

/* With optimization, this ends with a jump to another function. */
KEEP uint64_t next_factorial(uint64_t n) { return factorial(n + 1); }

__attribute__((noreturn)) KEEP void leave(long status)
{
    call_system(231, status, 0, 0);
    for (;;)
        __asm__ volatile("pause");
}
KEEP uint32_t check(uint32_t value)
{
    if (value == 0)
        leave(3);
    return value * 2;
}

/* What the processor and the system say differs from run to run. */
KEEP uint32_t find_model(uint32_t leaf)
{
    uint32_t a = leaf, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    return leaf == 0 ? b : a >> 4 & 15;
}
KEEP uint64_t read_clock(void)
{
    uint32_t low, high;
    __asm__ volatile("rdtsc" : "=a"(low), "=d"(high));
    return (uint64_t)high << 32 | low;
}
KEEP long find_process(void) { return call_system(39, 0, 0, 0); }

/* No input, no end, and an end that is a trap. */
KEEP uint32_t seven(void) { return 7; }
KEEP void wait_always(void)
{
    for (;;)
        __asm__ volatile("pause");
}
KEEP void stop(void) { __builtin_trap(); }

/* The start of the loop chooses with a number what comes next: (a > b ? a - b : 2 * b) + 5. */
KEEP uint32_t flat(uint32_t a, uint32_t b)
{
    volatile uint32_t state = 0x1b873593u;
    uint32_t result = 0;
    for (;;)
        switch (state)
        {
        case 0x1b873593u:
            state = a > b ? 0xcc9e2d51u : 0x85ebca6bu;
            break;
        case 0xcc9e2d51u:
            result = a - b;
            state = 0xc2b2ae35u;
            break;
        case 0x85ebca6bu:
            result = 2 * b;
            state = 0xc2b2ae35u;
            break;
        case 0xc2b2ae35u:
            result += 5;
            state = 0xe6546b64u;
            break;
        case 0xe6546b64u:
            return result;
        }
}

/* Small functions, which a description can show in the place of their calls. */
static KEEP uint32_t square(uint32_t x) { return x * x; }
static KEEP void store(uint32_t *place, uint32_t value) { *place = value; }
KEEP uint32_t add_squares(uint32_t a, uint32_t b)
{
    uint32_t sum;
    store(&sum, square(a));
    return sum + square(b);
}

static uint32_t numbers[9], product[9];
static uint8_t text[32];

__attribute__((used)) void run(long *stack)
{
    uint32_t a = 0, b = (uint32_t)stack[0];
    const char *word = stack[0] > 1 ? ((char **)(stack + 1))[1] : "sample";
    uint32_t size = 0;
    for (; word[size] && size < 31; ++size)
    {
        text[size] = (uint8_t)word[size];
        a = a * 10 + (uint8_t)word[size];
    }
    for (uint32_t at = 0; at < 9; ++at)
        numbers[at] = (a >> at) % 50;

    uint32_t sum = add_setting(a) + find_secret(a) + add_opaque(a, b) + digest(text, size);
    sum += sum_matrix(numbers, 3, 3) + sum_matrix(numbers, 0, 3);
    multiply(product, numbers, numbers, 3);
    sort((int32_t *)product, 9);
    sort((int32_t *)numbers, b);
    copy(text + 1, text, size);
    copy(text, text + 8, 4);
    sum += digest(text, 32) + digest(text, 0) + product[0] + product[8];
    sum += (uint32_t)(factorial(6) + next_factorial(b)) + check(b);
    sum += (find_model(0) ^ find_model(0)) + (find_model(1) & 0);
    sum += (uint32_t)(read_clock() > read_clock()) + (uint32_t)(find_process() < 0);
    sum += seven() + flat(a, b) + flat(b, a) + add_squares(a, b);
    leave(sum & 127);
}

__asm__(".globl _start\n_start:\n  mov %rsp, %rdi\n  and $-16, %rsp\n  call run\n  hlt\n");
