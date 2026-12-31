#include "sha256.hpp"
#include <algorithm>

#if (defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)
#define CHERNOBOG_TRACE_SHA_X86 1
#include <immintrin.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#define CHERNOBOG_TRACE_SHA_TARGET
#else
#include <cpuid.h>
#define CHERNOBOG_TRACE_SHA_TARGET __attribute__((target("sha,sse4.1"), noinline))
#endif
#endif

namespace chernobog::trace
{
namespace
{
alignas(16) constexpr uint32_t rounds[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

uint32_t rotate(uint32_t value, unsigned amount)
{
    return value >> amount | value << (32 - amount);
}

void compress_portable(uint32_t *state, const uint8_t *data, size_t blocks)
{
    for (; blocks; --blocks, data += 64)
    {
        uint32_t words[64];
        for (size_t index = 0; index < 16; ++index)
            words[index] = uint32_t(data[4 * index]) << 24 | uint32_t(data[4 * index + 1]) << 16 |
                           uint32_t(data[4 * index + 2]) << 8 | data[4 * index + 3];
        for (size_t index = 16; index < 64; ++index)
        {
            const uint32_t early = words[index - 15], late = words[index - 2];
            words[index] = words[index - 16] + words[index - 7] +
                           (rotate(early, 7) ^ rotate(early, 18) ^ early >> 3) +
                           (rotate(late, 17) ^ rotate(late, 19) ^ late >> 10);
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (size_t index = 0; index < 64; ++index)
        {
            const uint32_t first = h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) +
                                   ((e & f) ^ (~e & g)) + rounds[index] + words[index];
            const uint32_t second =
                (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d + first;
            d = c;
            c = b;
            b = a;
            a = first + second;
        }
        const uint32_t added[8] = {a, b, c, d, e, f, g, h};
        for (size_t index = 0; index < 8; ++index)
            state[index] += added[index];
    }
}

#ifdef CHERNOBOG_TRACE_SHA_X86
bool has_sha_instructions()
{
#if defined(_MSC_VER) && !defined(__clang__)
    int leaf[4];
    __cpuid(leaf, 0);
    if (leaf[0] < 7)
        return false;
    __cpuid(leaf, 1);
    const bool sse41 = leaf[2] >> 19 & 1;
    __cpuidex(leaf, 7, 0);
    return sse41 && (leaf[1] >> 29 & 1);
#else
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (!__get_cpuid(1, &a, &b, &c, &d) || !(c >> 19 & 1))
        return false;
    return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b >> 29 & 1);
#endif
}

CHERNOBOG_TRACE_SHA_TARGET void compress_x86(uint32_t *state, const uint8_t *data, size_t blocks)
{
    const __m128i order = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    const __m128i low =
        _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i *>(state)), 0xb1);
    const __m128i high =
        _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i *>(state + 4)), 0x1b);
    __m128i abef = _mm_alignr_epi8(low, high, 8);
    __m128i cdgh = _mm_blend_epi16(high, low, 0xf0);
    for (; blocks; --blocks, data += 64)
    {
        const __m128i start_abef = abef, start_cdgh = cdgh;
        __m128i words[4];
        for (int index = 0; index < 4; ++index)
            words[index] = _mm_shuffle_epi8(
                _mm_loadu_si128(reinterpret_cast<const __m128i *>(data + 16 * index)), order);
        for (int group = 0; group < 16; ++group)
        {
            __m128i &current = words[group & 3];
            if (group >= 4)
            {
                const __m128i last = words[(group + 3) & 3];
                const __m128i middle = _mm_alignr_epi8(last, words[(group + 2) & 3], 4);
                current = _mm_sha256msg1_epu32(current, words[(group + 1) & 3]);
                current = _mm_sha256msg2_epu32(_mm_add_epi32(current, middle), last);
            }
            const __m128i keys = _mm_add_epi32(
                current, _mm_load_si128(reinterpret_cast<const __m128i *>(rounds + 4 * group)));
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, keys);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(keys, 0x0e));
        }
        abef = _mm_add_epi32(abef, start_abef);
        cdgh = _mm_add_epi32(cdgh, start_cdgh);
    }
    const __m128i feba = _mm_shuffle_epi32(abef, 0x1b);
    const __m128i dchg = _mm_shuffle_epi32(cdgh, 0xb1);
    _mm_storeu_si128(reinterpret_cast<__m128i *>(state), _mm_blend_epi16(feba, dchg, 0xf0));
    _mm_storeu_si128(reinterpret_cast<__m128i *>(state + 4), _mm_alignr_epi8(dchg, feba, 8));
}
#endif

void compress(uint32_t *state, const uint8_t *data, size_t blocks)
{
#ifdef CHERNOBOG_TRACE_SHA_X86
    static const bool fast = has_sha_instructions();
    if (fast)
        return compress_x86(state, data, blocks);
#endif
    compress_portable(state, data, blocks);
}
} // namespace

void Sha256::update(Bytes bytes)
{
    length_ += bytes.size;
    if (filled_)
    {
        const size_t taken = std::min(bytes.size, block_.size() - filled_);
        std::copy_n(bytes.data, taken, block_.data() + filled_);
        filled_ += taken;
        bytes = bytes.from(taken);
        if (filled_ < block_.size())
            return;
        compress(state_.data(), block_.data(), 1);
        filled_ = 0;
    }
    if (const size_t blocks = bytes.size / 64)
    {
        compress(state_.data(), bytes.data, blocks);
        bytes = bytes.from(64 * blocks);
    }
    if (bytes.size)
        std::copy_n(bytes.data, bytes.size, block_.data());
    filled_ = bytes.size;
}

Digest Sha256::finish()
{
    const uint64_t bits = length_ * 8;
    uint8_t padding[72] = {0x80};
    const size_t zeros = (filled_ < 56 ? 56 : 120) - filled_;
    for (size_t index = 0; index < 8; ++index)
        padding[zeros + index] = uint8_t(bits >> (56 - 8 * index));
    update({padding, zeros + 8});
    Digest digest;
    for (size_t index = 0; index < digest.size(); ++index)
        digest[index] = uint8_t(state_[index / 4] >> (24 - 8 * (index % 4)));
    return digest;
}

std::string to_hex(Bytes bytes)
{
    static const char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(2 * bytes.size);
    for (const uint8_t byte : bytes)
    {
        text += digits[byte >> 4];
        text += digits[byte & 15];
    }
    return text;
}

std::optional<std::vector<uint8_t>> from_hex(const std::string &text)
{
    const auto digit = [](char character)
    {
        const char lower = char(character | 0x20);
        return character >= '0' && character <= '9' ? character - '0'
               : lower >= 'a' && lower <= 'f'       ? lower - 'a' + 10
                                                    : -1;
    };
    std::vector<uint8_t> bytes;
    for (size_t at = 0; at < text.size();)
    {
        if (text[at] == ' ')
        {
            ++at;
            continue;
        }
        const int high = digit(text[at]), low = at + 1 < text.size() ? digit(text[at + 1]) : -1;
        if (high < 0 || low < 0)
            return std::nullopt;
        bytes.push_back(uint8_t(high << 4 | low));
        at += 2;
    }
    return bytes;
}
} // namespace chernobog::trace
