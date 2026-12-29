// x86-64 ELF, GCC -O0 -fno-omit-frame-pointer -fstack-protector-strong -msse2
#include <emmintrin.h>
#include <stdint.h>

struct words
{
    uint64_t first;
    uint64_t second;
};

__attribute__((noinline)) struct words packed_words(uint64_t x)
{
    const uint64_t k = UINT64_C(0x87543126);
    const uint64_t word = x | UINT64_C(0x9123ABCD);
    const uint64_t noise = UINT64_C(353) * (x ^ word);
    const uint64_t adjustment = UINT64_C(91) * (x & UINT64_C(0x254312));
    const uint64_t a = noise - k * word - adjustment - noise;
    const uint64_t b = -k * (~word & ~x);
    __m128i sum =
        _mm_add_epi64(_mm_loadl_epi64((const __m128i *)&a), _mm_loadl_epi64((const __m128i *)&b));
    uint64_t low;
    _mm_storel_epi64((__m128i *)&low, sum);
    uint64_t first = low + adjustment;
    uint64_t second = (low + adjustment) | 1;
    return (struct words){first, second};
}

// No scalar arithmetic outside the projection: the low lane is the root.
__attribute__((noinline)) uint64_t packed_difference(uint64_t x)
{
    const uint64_t k = UINT64_C(173);
    const uint64_t a = -k * ~x, b = k * x;
    const __m128i diff =
        _mm_sub_epi64(_mm_loadl_epi64((const __m128i *)&a), _mm_loadl_epi64((const __m128i *)&b));
    uint64_t low;
    _mm_storel_epi64((__m128i *)&low, diff);
    return low;
}

__attribute__((noinline)) int check_words(uint64_t x)
{
    struct words pair = packed_words(x);
    return pair.first == UINT64_C(0x87543126) && pair.second == UINT64_C(0x87543127);
}

__attribute__((noinline)) int check_word_loop(uint64_t x)
{
    const uint64_t inputs[] = {x, ~x, x + 1};
    for (unsigned i = 0; i < 3; ++i)
    {
        struct words pair = packed_words(inputs[i]);
        if (pair.first != UINT64_C(0x87543126) || pair.second != UINT64_C(0x87543127))
            return 0;
    }
    return 1;
}

// The address spill is still live on one arm of the branch after local
// optimization. It must not be discarded with dead inlined pointer copies.
__attribute__((noinline)) uint64_t live_pointer(uint64_t x)
{
    uint64_t value = x + 17;
    uint64_t *p = &value;
    if (x != 0)
        return *p;
    return 0;
}

__attribute__((noinline)) uint64_t use_pointer(uint64_t x) { return live_pointer(x) + 1; }

// A similar pair of loads followed by a partial write is not the same
// return pattern, even when the caller spills both registers side by side.
__attribute__((naked, noinline, no_stack_protector)) struct words changed_high(uint64_t x)
{
    __asm__("push %rbp\n"
            "mov %rsp, %rbp\n"
            "mov %rdi, -16(%rbp)\n"
            "mov %rdi, -8(%rbp)\n"
            "mov -16(%rbp), %rax\n"
            "mov -8(%rbp), %rdx\n"
            "mov $1, %dl\n"
            "leave\n"
            "ret");
}

__attribute__((noinline)) uint64_t check_changed(uint64_t x)
{
    struct words pair = changed_high(x);
    return pair.first ^ pair.second;
}

int main(void)
{
    uint64_t x = 0;
    for (unsigned i = 0; i < 4096; ++i)
    {
        if (!check_words(x) || !check_word_loop(x) || packed_difference(x) != 173 ||
            check_changed(x) != ((x & 255) ^ 1) || use_pointer(x) != (x ? x + 18 : 1))
            return 1;
        x = x * UINT64_C(6364136223846793005) + 1;
    }
    return 0;
}
