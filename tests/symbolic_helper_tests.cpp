// Functions that stand for machine instructions, such as `_mm_add_epi8`: their steps are
// executed with random numbers, and the results are compared with plain loops over bytes.
#include "symbolic/code/helpers.hpp"
#include "symbolic/code/machine.hpp"

#include <cstdio>
#include <functional>
#include <map>

using namespace chernobog::symbolic;

namespace
{
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
    return false;
}

using Bytes = std::vector<uint8_t>;

struct Random
{
    uint64_t state = 1;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t mixed = (state ^ state >> 30) * 0xbf58476d1ce4e5b9;
        mixed = (mixed ^ mixed >> 27) * 0x94d049bb133111eb;
        return mixed ^ mixed >> 31;
    }
    // Often with zeros, ones and signs, which decide comparisons and saturation.
    Bytes bytes(size_t size)
    {
        static const uint8_t special[] = {0, 1, 0x7f, 0x80, 0xff};
        Bytes result(size);
        const bool is_special = next() % 2;
        for (uint8_t &byte : result)
            byte = is_special ? special[next() % 5] : uint8_t(next());
        return result;
    }
};
Random random_numbers;

// `size` is in bytes everywhere below.
uint64_t get(const Bytes &bytes, size_t index, size_t size)
{
    uint64_t value = 0;
    for (size_t at = 0; at < size; ++at)
        value |= uint64_t(bytes[index * size + at]) << (at * 8);
    return value;
}
void put(Bytes &bytes, size_t index, size_t size, uint64_t value)
{
    for (size_t at = 0; at < size; ++at)
        bytes[index * size + at] = uint8_t(value >> (at * 8));
}
int64_t get_signed(const Bytes &bytes, size_t index, size_t size)
{
    const uint64_t value = get(bytes, index, size);
    const unsigned unused = unsigned(64 - size * 8);
    return int64_t(value << unused) >> unused;
}

constexpr uint64_t memory_start = 0x7000;

class Memory : public World
{
  public:
    std::map<uint64_t, uint8_t> contents;

    void fill(const Bytes &bytes)
    {
        contents.clear();
        for (size_t at = 0; at < bytes.size(); ++at)
            contents[memory_start + at] = bytes[at];
    }
    Bytes read(size_t size) const
    {
        Bytes bytes;
        for (size_t at = 0; at < size; ++at)
            bytes.push_back(contents.at(memory_start + at));
        return bytes;
    }

    MaybeNumber load(const MaybeNumber &address, uint32_t bits) override
    {
        Bytes bytes;
        for (uint32_t at = 0; at < bits / 8; ++at)
        {
            const auto found = contents.find(address->low() + at);
            if (found == contents.end())
                return std::nullopt;
            bytes.push_back(found->second);
        }
        return Number::from_bytes(bytes.data(), bytes.size());
    }
    void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) override
    {
        Bytes bytes(bits / 8);
        value->to_bytes(bytes.data());
        for (uint32_t at = 0; at < bytes.size(); ++at)
            contents[address->low() + at] = bytes[at];
    }
    void call(const Call &, const MaybeNumber &, const std::vector<MaybeNumber> &,
              RegisterFile &) override
    {
        check(false, "a helper with a model does not call anything");
    }
    MaybeNumber name(const Step &, const Named &, const std::vector<MaybeNumber> &) override
    {
        return std::nullopt;
    }
    uint64_t locate(uint64_t address) override { return address; }
};

// Registers: one for each argument, the result, and the start of FS and GS.
constexpr uint32_t argument_size = 64, result_place = 512, fs_place = 576, gs_place = 584;
constexpr uint32_t register_bytes = 592;

struct Use
{
    std::string name;
    // The bytes of the arguments and of the result, which can be zero.
    std::vector<Bytes> arguments;
    size_t result = 0;
    // Arguments that are numbers in the instruction, and those that are registers.
    std::vector<size_t> constants, places;
};

struct Results
{
    bool has_model = false;
    std::optional<Bytes> value;
    std::vector<Bytes> places;
};

Results run(const Use &use, Memory &memory)
{
    Code code;
    code.address_bits = 64;
    code.register_bytes = register_bytes;
    code.registers.push_back({{0, register_bytes}, "all", false});
    code.blocks.resize(1);
    Block &block = code.blocks[0];
    block.marks.push_back({0x1000, 1, 0});
    Builder builder(code, block);
    RegisterFile registers(register_bytes);
    HelperUse helper;
    helper.name = use.name;
    helper.bits = uint32_t(use.result * 8);
    helper.fs_base = Place{fs_place, 8};
    helper.gs_base = Place{gs_place, 8};
    helper.destination = Place{result_place, uint32_t(use.result ? use.result : 8)};
    registers.write(fs_place, Number(64, memory_start));
    registers.write(gs_place, Number(64, memory_start - 0x100));
    registers.write(result_place, Number::ones(512));
    const auto has = [](const std::vector<size_t> &list, size_t index)
    {
        for (size_t each : list)
            if (each == index)
                return true;
        return false;
    };
    for (size_t at = 0; at < use.arguments.size(); ++at)
    {
        const Bytes &bytes = use.arguments[at];
        const Number number = Number::from_bytes(bytes.data(), bytes.size());
        const Place place{uint32_t(at) * argument_size, uint32_t(bytes.size())};
        HelperArgument argument;
        if (has(use.constants, at))
            argument.value = builder.number(number);
        else
        {
            registers.write(place.offset, number);
            if (has(use.places, at))
                argument.place = place;
            else
                argument.value = builder.read(place);
        }
        helper.arguments.push_back(argument);
    }
    const size_t before = builder.count();
    Results results;
    const std::optional<uint32_t> result = add_helper(builder, helper);
    results.has_model = result.has_value();
    if (!result)
    {
        check(builder.count() == before, use.name + " has no model, but left steps");
        return results;
    }
    if (use.result != 0 && check(*result != Step::none, use.name + " has no result"))
        builder.write(result_place, *result);
    check_code(code);
    Machine(code, memory, registers).execute({0, 0});
    const auto read = [&](Place place) -> std::optional<Bytes>
    {
        const MaybeNumber number = registers.read(place);
        if (!number)
            return std::nullopt;
        Bytes bytes(place.size);
        number->to_bytes(bytes.data());
        return bytes;
    };
    if (use.result != 0)
        results.value = read({result_place, uint32_t(use.result)});
    for (size_t at : use.places)
        results.places.push_back(
            read({uint32_t(at) * argument_size, uint32_t(use.arguments[at].size())})
                .value_or(Bytes()));
    return results;
}

using Calculation = std::function<Bytes(const std::vector<Bytes> &)>;

// A function without any effect. `sizes` has the bytes of the arguments.
void test_pure(const std::string &name, const std::vector<size_t> &sizes, size_t result,
               const Calculation &expected, const std::vector<size_t> &constants = {})
{
    Memory memory;
    for (int round = 0; round < 60; ++round)
    {
        Use use{name, {}, result, constants, {}};
        for (size_t size : sizes)
            use.arguments.push_back(random_numbers.bytes(size));
        const Results results = run(use, memory);
        if (!check(results.has_model, name + " has no model") ||
            !check(results.value == expected(use.arguments), name + " is wrong"))
            return;
    }
}

uint64_t rotate_left(uint64_t value, uint64_t distance, unsigned bits)
{
    for (uint64_t at = 0; at < distance % bits; ++at)
        value = (value << 1 | value >> (bits - 1)) & (~uint64_t(0) >> (64 - bits));
    return value;
}

void test_numbers()
{
    for (const size_t size : {1, 2, 4, 8})
    {
        const unsigned bits = unsigned(size * 8);
        const auto rotate = [=](bool is_left)
        {
            return [=](const std::vector<Bytes> &of)
            {
                Bytes result(size);
                const uint64_t distance = of[1][0] % bits;
                put(result, 0, size,
                    rotate_left(get(of[0], 0, size), is_left ? distance : bits - distance, bits));
                return result;
            };
        };
        const std::string text = std::to_string(size), long_text = std::to_string(bits);
        test_pure("__ROL" + text + "__", {size, 1}, size, rotate(true));
        test_pure("__ROR" + text + "__", {size, 1}, size, rotate(false));
        test_pure("__builtin_rotateleft" + long_text, {size, 1}, size, rotate(true));
        test_pure("__builtin_rotateright" + long_text, {size, size}, size, rotate(false));
    }
    const auto swap = [](const std::vector<Bytes> &of)
    { return Bytes(of[0].rbegin(), of[0].rend()); };
    test_pure("_byteswap_ushort", {2}, 2, swap);
    test_pure("_byteswap_ulong", {4}, 4, swap);
    test_pure("_byteswap_uint64", {8}, 8, swap);
    test_pure("__builtin_bswap16", {2}, 2, swap);
    test_pure("__builtin_bswap32", {4}, 4, swap);
    test_pure("__builtin_bswap64", {8}, 8, swap);
    // The number of ones, or of zeros before the first one from either end.
    const auto count = [](char kind)
    {
        return [=](const std::vector<Bytes> &of)
        {
            const size_t bits = of[0].size() * 8;
            const uint64_t value = get(of[0], 0, of[0].size());
            uint64_t found = 0;
            for (size_t at = 0; at < bits; ++at)
            {
                const bool bit = value >> (kind == 'l' ? bits - 1 - at : at) & 1;
                if (kind == 'p')
                    found += bit;
                else if (bit)
                    break;
                else
                    ++found;
            }
            Bytes result(of[0].size());
            put(result, 0, result.size(), found);
            return result;
        };
    };
    test_pure("__lzcnt16", {2}, 2, count('l'));
    test_pure("__lzcnt", {4}, 4, count('l'));
    test_pure("__lzcnt32", {4}, 4, count('l'));
    test_pure("__lzcnt64", {8}, 8, count('l'));
    test_pure("__popcnt16", {2}, 2, count('p'));
    test_pure("__popcnt", {4}, 4, count('p'));
    test_pure("__popcnt64", {8}, 8, count('p'));
    test_pure("__builtin_popcountll", {8}, 8, count('p'));
    for (const char *start : {"_", "__"})
        for (const size_t size : {4, 8})
        {
            const std::string bits = std::to_string(size * 8);
            test_pure(start + ("tzcnt_u" + bits), {size}, size, count('t'));
            test_pure(start + ("lzcnt_u" + bits), {size}, size, count('l'));
        }
}

// Operations with two lanes of `size` bytes.
using Lane = std::function<uint64_t(uint64_t, uint64_t)>;
using SignedLane = std::function<int64_t(int64_t, int64_t)>;

void test_lanes(const std::string &operation, const std::string &end, size_t size, const Lane &make)
{
    for (const size_t total : {16, 32})
        test_pure((total == 16 ? "_mm_" : "_mm256_") + operation + end, {total, total}, total,
                  [&](const std::vector<Bytes> &of)
                  {
                      Bytes result(total);
                      for (size_t at = 0; at < total / size; ++at)
                          put(result, at, size, make(get(of[0], at, size), get(of[1], at, size)));
                      return result;
                  });
}
void test_signed_lanes(const std::string &operation, const std::string &end, size_t size,
                       const SignedLane &make)
{
    for (const size_t total : {16, 32})
        test_pure(
            (total == 16 ? "_mm_" : "_mm256_") + operation + end, {total, total}, total,
            [&](const std::vector<Bytes> &of)
            {
                Bytes result(total);
                for (size_t at = 0; at < total / size; ++at)
                    put(result, at, size,
                        uint64_t(make(get_signed(of[0], at, size), get_signed(of[1], at, size))));
                return result;
            });
}

int64_t limit(int64_t value, int64_t least, int64_t most)
{
    return value < least ? least : value > most ? most : value;
}

void test_vector_lanes()
{
    for (const size_t size : {1, 2, 4, 8})
    {
        const std::string text = std::to_string(size * 8);
        const std::string plain = "_epi" + text;
        test_lanes("add", plain, size, [](uint64_t a, uint64_t b) { return a + b; });
        test_lanes("sub", plain, size, [](uint64_t a, uint64_t b) { return a - b; });
        test_lanes("cmpeq", plain, size,
                   [](uint64_t a, uint64_t b) { return a == b ? ~uint64_t(0) : 0; });
        test_signed_lanes("cmpgt", plain, size,
                          [](int64_t a, int64_t b) { return a > b ? -1 : 0; });
        if (size == 8)
            continue;
        test_signed_lanes("min", plain, size, [](int64_t a, int64_t b) { return a < b ? a : b; });
        test_signed_lanes("max", plain, size, [](int64_t a, int64_t b) { return a < b ? b : a; });
        test_lanes("min", "_epu" + text, size,
                   [](uint64_t a, uint64_t b) { return a < b ? a : b; });
        test_lanes("max", "_epu" + text, size,
                   [](uint64_t a, uint64_t b) { return a < b ? b : a; });
        if (size == 1)
            continue;
        test_lanes("mullo", plain, size, [](uint64_t a, uint64_t b) { return a * b; });
    }
    for (const size_t size : {1, 2})
    {
        const std::string text = std::to_string(size * 8);
        const int64_t half = int64_t(1) << (size * 8 - 1);
        const int64_t all = half * 2 - 1;
        test_signed_lanes("adds", "_epi" + text, size,
                          [=](int64_t a, int64_t b) { return limit(a + b, -half, half - 1); });
        test_signed_lanes("subs", "_epi" + text, size,
                          [=](int64_t a, int64_t b) { return limit(a - b, -half, half - 1); });
        test_lanes("adds", "_epu" + text, size,
                   [=](uint64_t a, uint64_t b) { return uint64_t(limit(int64_t(a + b), 0, all)); });
        test_lanes("subs", "_epu" + text, size, [=](uint64_t a, uint64_t b)
                   { return uint64_t(limit(int64_t(a) - int64_t(b), 0, all)); });
    }
    for (const char *end : {"_si128", "_ps", "_pd"})
        for (const auto &[name, make] :
             {std::pair("and", Lane([](uint64_t a, uint64_t b) { return a & b; })),
              std::pair("or", Lane([](uint64_t a, uint64_t b) { return a | b; })),
              std::pair("xor", Lane([](uint64_t a, uint64_t b) { return a ^ b; })),
              std::pair("andnot", Lane([](uint64_t a, uint64_t b) { return ~a & b; }))})
        {
            const Lane &operation = make;
            const auto expected = [&](const std::vector<Bytes> &of)
            {
                Bytes result(of[0].size());
                for (size_t at = 0; at < result.size(); ++at)
                    put(result, at, 1, operation(of[0][at], of[1][at]));
                return result;
            };
            test_pure(std::string("_mm_") + name + end, {16, 16}, 16, expected);
            const std::string wide = std::string(end) == "_si128" ? "_si256" : end;
            test_pure(std::string("_mm256_") + name + wide, {32, 32}, 32, expected);
        }
    // Products of every second lane.
    for (const bool has_sign : {false, true})
        for (const size_t total : {16, 32})
            test_pure(std::string(total == 16 ? "_mm_" : "_mm256_") +
                          (has_sign ? "mul_epi32" : "mul_epu32"),
                      {total, total}, total,
                      [&](const std::vector<Bytes> &of)
                      {
                          Bytes result(total);
                          for (size_t at = 0; at < total / 8; ++at)
                              put(result, at, 8,
                                  has_sign ? uint64_t(get_signed(of[0], at * 2, 4) *
                                                      get_signed(of[1], at * 2, 4))
                                           : get(of[0], at * 2, 4) * get(of[1], at * 2, 4));
                          return result;
                      });
}

void test_vector_moves()
{
    for (const size_t total : {16, 32})
    {
        const std::string start = total == 16 ? "_mm_" : "_mm256_";
        for (const size_t size : {1, 2, 4, 8})
        {
            const std::string end = "_epi" + std::to_string(size * 8);
            // In each 16 bytes, lanes of both operands in turn.
            const auto unpack = [=](bool is_high)
            {
                return [=](const std::vector<Bytes> &of)
                {
                    Bytes result;
                    for (size_t part = 0; part < total; part += 16)
                        for (size_t at = 0; at < 8; at += size)
                            for (const Bytes &operand : of)
                                for (size_t byte = 0; byte < size; ++byte)
                                    result.push_back(operand[part + at + byte + (is_high ? 8 : 0)]);
                    return result;
                };
            };
            test_pure(start + "unpacklo" + end, {total, total}, total, unpack(false));
            test_pure(start + "unpackhi" + end, {total, total}, total, unpack(true));
            if (size >= 4)
            {
                const char *const other = size == 4 ? "_ps" : "_pd";
                test_pure(start + "unpacklo" + other, {total, total}, total, unpack(false));
            }
            const auto mask = [=](const std::vector<Bytes> &of)
            {
                Bytes result(4);
                uint64_t bits = 0;
                for (size_t at = 0; at < total / size; ++at)
                    bits |= uint64_t(get_signed(of[0], at, size) < 0) << at;
                put(result, 0, 4, bits);
                return result;
            };
            if (size != 2)
                test_pure(start + "movemask" +
                              (size == 1   ? "_epi8"
                               : size == 4 ? "_ps"
                                           : "_pd"),
                          {total}, 4, mask);
            test_pure(start + "set1" + end, {size}, total,
                      [=](const std::vector<Bytes> &of)
                      {
                          Bytes result(total);
                          for (size_t at = 0; at < total; ++at)
                              result[at] = of[0][at % size];
                          return result;
                      });
            if (size == 1)
                continue;
            // By a number, and by the lowest 64 bits of a vector.
            for (const bool is_number : {true, false})
                for (const std::string operation : {"sll", "srl", "sra"})
                {
                    if (operation == "sra" && size == 8)
                        continue;
                    const auto shift = [=](const std::vector<Bytes> &of)
                    {
                        const uint64_t distance = get(of[1], 0, is_number ? 1 : 8);
                        const uint64_t bits = size * 8;
                        Bytes result(total);
                        for (size_t at = 0; at < total / size; ++at)
                        {
                            const uint64_t value = get(of[0], at, size);
                            const int64_t with_sign = get_signed(of[0], at, size);
                            const uint64_t moved =
                                operation == "sll" ? distance < bits ? value << distance : 0
                                : operation == "srl"
                                    ? distance < bits ? value >> distance : 0
                                    : uint64_t(with_sign >> (distance < bits ? distance : 63));
                            put(result, at, size, moved);
                        }
                        return result;
                    };
                    test_pure(start + operation + (is_number ? "i" : "") + end,
                              {total, is_number ? size_t(1) : size_t(16)}, total, shift);
                }
        }
        for (const bool is_left : {true, false})
            for (const std::string name : {is_left ? "slli" : "srli", is_left ? "bslli" : "bsrli"})
                test_pure(
                    start + name + "_si" + std::to_string(total * 8), {total, 1}, total,
                    [=](const std::vector<Bytes> &of)
                    {
                        Bytes result(total);
                        const size_t distance = of[1][0];
                        for (size_t at = 0; at < total; ++at)
                        {
                            const size_t place = at % 16, part = at - place;
                            if (is_left ? place >= distance : place + distance < 16)
                                result[at] =
                                    of[0][part + (is_left ? place - distance : place + distance)];
                        }
                        return result;
                    });
        // Lanes of the second operand come after those of the first one, in each 16 bytes.
        for (const size_t size : {2, 4})
            for (const bool has_sign : {true, false})
                test_pure(start + (has_sign ? "packs" : "packus") + "_epi" +
                              std::to_string(size * 8),
                          {total, total}, total,
                          [=](const std::vector<Bytes> &of)
                          {
                              const int64_t half = int64_t(1) << (size * 4 - 1);
                              Bytes result;
                              for (size_t part = 0; part < total / 16; ++part)
                                  for (const Bytes &operand : of)
                                      for (size_t at = 0; at < 16 / size; ++at)
                                      {
                                          const int64_t value =
                                              get_signed(operand, part * 16 / size + at, size);
                                          Bytes lane(size / 2);
                                          put(lane, 0, size / 2,
                                              uint64_t(has_sign ? limit(value, -half, half - 1)
                                                                : limit(value, 0, half * 2 - 1)));
                                          result.insert(result.end(), lane.begin(), lane.end());
                                      }
                              return result;
                          });
        test_pure(start + "shuffle_epi8", {total, total}, total,
                  [=](const std::vector<Bytes> &of)
                  {
                      Bytes result(total);
                      for (size_t at = 0; at < total; ++at)
                          if ((of[1][at] & 0x80) == 0)
                              result[at] = of[0][at / 16 * 16 + of[1][at] % 16];
                      return result;
                  });
        test_pure(start + "shuffle_epi32", {total, 1}, total,
                  [=](const std::vector<Bytes> &of)
                  {
                      Bytes result(total);
                      for (size_t at = 0; at < total / 4; ++at)
                          put(result, at, 4,
                              get(of[0], at / 4 * 4 + (of[1][0] >> (at % 4 * 2) & 3), 4));
                      return result;
                  },
                  {1});
        test_pure(start + "shuffle_ps", {total, total, 1}, total,
                  [=](const std::vector<Bytes> &of)
                  {
                      Bytes result(total);
                      for (size_t at = 0; at < total / 4; ++at)
                          put(result, at, 4,
                              get(of[at % 4 / 2], at / 4 * 4 + (of[2][0] >> (at % 4 * 2) & 3), 4));
                      return result;
                  },
                  {2});
        test_pure(start + "shuffle_pd", {total, total, 1}, total,
                  [=](const std::vector<Bytes> &of)
                  {
                      Bytes result(total);
                      for (size_t at = 0; at < total / 8; ++at)
                          put(result, at, 8, get(of[at % 2], at / 2 * 2 + (of[2][0] >> at & 1), 8));
                      return result;
                  },
                  {2});
        for (const bool is_high : {false, true})
            test_pure(start + (is_high ? "shufflehi" : "shufflelo") + "_epi16", {total, 1}, total,
                      [=](const std::vector<Bytes> &of)
                      {
                          Bytes result = of[0];
                          for (size_t part = 0; part < total / 16; ++part)
                              for (size_t at = 0; at < 4; ++at)
                              {
                                  const size_t first = part * 8 + (is_high ? 4 : 0);
                                  put(result, first + at, 2,
                                      get(of[0], first + (of[1][0] >> (at * 2) & 3), 2));
                              }
                          return result;
                      },
                      {1});
    }
    for (const size_t size : {1, 2, 4, 8})
    {
        const std::string end = "_epi" + std::to_string(size * 8);
        test_pure("_mm_extract" + end, {16, 1}, size,
                  [=](const std::vector<Bytes> &of)
                  {
                      Bytes result(size);
                      put(result, 0, size, get(of[0], of[1][0] % (16 / size), size));
                      return result;
                  },
                  {1});
        test_pure("_mm_insert" + end, {16, size, 1}, 16,
                  [=](const std::vector<Bytes> &of)
                  {
                      Bytes result = of[0];
                      put(result, of[2][0] % (16 / size), size, get(of[1], 0, size));
                      return result;
                  },
                  {2});
    }
    // Parts of 8 bytes, by the operand and the number of the part. Nothing is zero.
    using Parts = std::vector<std::optional<std::pair<size_t, size_t>>>;
    const auto take = [](const Parts &parts)
    {
        return [=](const std::vector<Bytes> &of)
        {
            Bytes result(parts.size() * 8);
            for (size_t at = 0; at < parts.size(); ++at)
                if (parts[at])
                    put(result, at, 8, get(of[parts[at]->first], parts[at]->second, 8));
            return result;
        };
    };
    using Part = std::pair<size_t, size_t>;
    test_pure("_mm_movehl_ps", {16, 16}, 16, take({Part{1, 1}, Part{0, 1}}));
    test_pure("_mm_movelh_ps", {16, 16}, 16, take({Part{0, 0}, Part{1, 0}}));
    test_pure("_mm_move_epi64", {16}, 16, take({Part{0, 0}, std::nullopt}));
    test_pure("_mm_cvtsi64_si128", {8}, 16, take({Part{0, 0}, std::nullopt}));
    test_pure("_mm_cvtsi128_si64", {16}, 8, take({Part{0, 0}}));
    test_pure("_mm_setzero_si128", {}, 16, take({std::nullopt, std::nullopt}));
}

Bytes address_bytes(uint64_t address)
{
    Bytes bytes(8);
    put(bytes, 0, 8, address);
    return bytes;
}

// The first argument is the address of `size` bytes. `make` gets the old contents and the
// other arguments, and returns the result and the new contents.
using Update =
    std::function<std::pair<uint64_t, uint64_t>(uint64_t, const std::vector<uint64_t> &)>;

void test_update(const std::string &name, size_t size, size_t operands, size_t result,
                 const Update &make, size_t more = 0)
{
    for (int round = 0; round < 60; ++round)
    {
        Memory memory;
        const Bytes old = random_numbers.bytes(size);
        memory.fill(old);
        Use use{name, {address_bytes(memory_start)}, result, {}, {}};
        std::vector<uint64_t> values;
        for (size_t at = 0; at < operands; ++at)
        {
            // Equal values matter for an exchange that compares.
            use.arguments.push_back(random_numbers.next() % 3 ? random_numbers.bytes(size) : old);
            values.push_back(get(use.arguments.back(), 0, size));
        }
        for (size_t at = 0; at < more; ++at)
            use.arguments.push_back(random_numbers.bytes(4));
        const Results results = run(use, memory);
        if (!check(results.has_model, name + " has no model"))
            return;
        const auto [value, contents] = make(get(old, 0, size), values);
        Bytes expected(result), changed(size);
        put(expected, 0, result, value);
        put(changed, 0, size, contents);
        if (!check(result == 0 || results.value == expected, name + " has a wrong result") ||
            !check(memory.read(size) == changed, name + " leaves wrong contents"))
            return;
    }
}

void test_memory()
{
    struct Operation
    {
        const char *name;
        std::function<uint64_t(uint64_t, uint64_t)> make;
    };
    const std::vector<Operation> operations = {
        {"add", [](uint64_t a, uint64_t b) { return a + b; }},
        {"sub", [](uint64_t a, uint64_t b) { return a - b; }},
        {"and", [](uint64_t a, uint64_t b) { return a & b; }},
        {"or", [](uint64_t a, uint64_t b) { return a | b; }},
        {"xor", [](uint64_t a, uint64_t b) { return a ^ b; }},
        {"nand", [](uint64_t a, uint64_t b) { return ~(a & b); }}};
    using Values = std::vector<uint64_t>;
    for (const size_t size : {1, 2, 4, 8})
    {
        for (const Operation &operation : operations)
        {
            const std::string name = operation.name;
            const Update old = [&](uint64_t before, const Values &of)
            { return std::pair(before, operation.make(before, of[0])); };
            const Update changed = [&](uint64_t before, const Values &of)
            {
                const uint64_t after = operation.make(before, of[0]);
                return std::pair(after, after);
            };
            test_update("__sync_fetch_and_" + name, size, 1, size, old);
            test_update("__sync_" + name + "_and_fetch", size, 1, size, changed);
            test_update("__atomic_fetch_" + name, size, 1, size, old, 1);
            test_update("__atomic_" + name + "_fetch", size, 1, size, changed, 1);
        }
        const Update exchange = [](uint64_t before, const Values &of)
        { return std::pair(before, of[0]); };
        test_update("__atomic_exchange_n", size, 1, size, exchange, 1);
        test_update("__sync_lock_test_and_set", size, 1, size, exchange);
        test_update("__atomic_store_n", size, 1, 0, exchange, 1);
        test_update(
            "__atomic_load_n", size, 0, size,
            [](uint64_t before, const Values &) { return std::pair(before, before); }, 1);
        // The value that is expected comes first here, and last in the family below.
        test_update("__sync_val_compare_and_swap", size, 2, size,
                    [](uint64_t before, const Values &of)
                    { return std::pair(before, before == of[0] ? of[1] : before); });
        test_update(
            "__sync_bool_compare_and_swap", size, 2, 1, [](uint64_t before, const Values &of)
            { return std::pair(uint64_t(before == of[0]), before == of[0] ? of[1] : before); });
        const std::string end = size == 4 ? "" : std::to_string(size * 8);
        test_update("_InterlockedCompareExchange" + end, size, 2, size,
                    [](uint64_t before, const Values &of)
                    { return std::pair(before, before == of[1] ? of[0] : before); });
        test_update("_InterlockedExchange" + end, size, 1, size, exchange);
        test_update("_InterlockedExchangeAdd" + end, size, 1, size,
                    [](uint64_t before, const Values &of)
                    { return std::pair(before, before + of[0]); });
        test_update("_InterlockedOr" + end, size, 1, size, [](uint64_t before, const Values &of)
                    { return std::pair(before, before | of[0]); });
        test_update("_InterlockedIncrement" + end, size, 0, size,
                    [](uint64_t before, const Values &)
                    { return std::pair(before + 1, before + 1); });
        test_update("_InterlockedDecrement" + end, size, 0, size,
                    [](uint64_t before, const Values &)
                    { return std::pair(before - 1, before - 1); });
    }
    test_update("_InterlockedAdd", 4, 1, 4, [](uint64_t before, const Values &of)
                { return std::pair(before + of[0], before + of[0]); });

    Memory memory;
    const Bytes contents = random_numbers.bytes(64);
    const Bytes address = address_bytes(memory_start + 8);
    const auto part = [&](size_t from, size_t size)
    { return Bytes(contents.begin() + long(from), contents.begin() + long(from + size)); };
    memory.fill(contents);
    for (const char *name : {"_mm_loadu_si128", "_mm_load_ps", "_mm_loadu_pd"})
        check(run({name, {address}, 16, {}, {}}, memory).value == part(8, 16), name);
    check(run({"_mm256_loadu_si256", {address}, 32, {}, {}}, memory).value == part(8, 32),
          "_mm256_loadu_si256");
    Bytes expected = part(8, 8);
    expected.resize(16);
    check(run({"_mm_loadl_epi64", {address}, 16, {}, {}}, memory).value == expected,
          "_mm_loadl_epi64");
    const Bytes vector = random_numbers.bytes(16);
    expected = Bytes(vector.begin(), vector.begin() + 8);
    const Bytes loaded = part(8, 8);
    expected.insert(expected.end(), loaded.begin(), loaded.end());
    check(run({"_mm_loadh_ps", {vector, address}, 16, {}, {}}, memory).value == expected,
          "_mm_loadh_ps");
    // Without the old vector, the register that gets the result has it. It is full of ones.
    expected = loaded;
    expected.resize(16, 0xff);
    check(run({"_mm_loadl_pd", {address}, 16, {}, {}}, memory).value == expected, "_mm_loadl_pd");
    for (const auto &[name, from, size] : {std::tuple("_mm_storeu_si128", size_t(0), size_t(16)),
                                           std::tuple("_mm_storel_epi64", size_t(0), size_t(8)),
                                           std::tuple("_mm_storeh_pd", size_t(8), size_t(8))})
    {
        memory.fill(contents);
        run({name, {address, vector}, 0, {}, {}}, memory);
        expected = contents;
        for (size_t at = 0; at < size; ++at)
            expected[8 + at] = vector[from + at];
        check(memory.read(64) == expected, name);
    }

    // FS begins at the memory, and GS 256 bytes before it.
    memory.fill(contents);
    Bytes offset(4);
    offset[0] = 8;
    check(run({"__readfsqword", {offset}, 8, {}, {}}, memory).value == part(8, 8), "__readfsqword");
    offset[1] = 1;
    check(run({"__readgsdword", {offset}, 4, {}, {}}, memory).value == part(8, 4), "__readgsdword");
    Bytes far = address_bytes(uint64_t(0) - memory_start);
    memory.contents[0] = 0x5a;
    check(run({"__readfsbyte", {far}, 1, {}, {}}, memory).value == Bytes{0x5a},
          "an offset with 64 bits");
    run({"__writefsword", {Bytes{2, 0, 0, 0}, Bytes{0x12, 0x34}}, 0, {}, {}}, memory);
    check(memory.contents[memory_start + 2] == 0x12 && memory.contents[memory_start + 3] == 0x34,
          "__writefsword");
}

void test_bits()
{
    Memory memory;
    for (const size_t size : {4, 8})
        for (int round = 0; round < 200; ++round)
        {
            const std::string end = size == 8 ? "64" : "";
            const uint64_t bits = size * 8;
            const uint64_t mask = ~uint64_t(0) >> (64 - bits);
            Bytes operand = random_numbers.bytes(size);
            if (round % 4 == 0)
                operand.assign(size, 0);
            const uint64_t value = get(operand, 0, size);
            const Bytes before = random_numbers.bytes(4);
            for (const bool is_forward : {true, false})
            {
                uint64_t index = get(before, 0, 4);
                for (uint64_t at = 0; at < bits; ++at)
                    if (value >> (is_forward ? bits - 1 - at : at) & 1)
                        index = is_forward ? bits - 1 - at : at;
                Bytes expected(4);
                put(expected, 0, 4, index);
                const std::string name = (is_forward ? "_BitScanForward" : "_BitScanReverse") + end;
                // The place has as many bytes as the operand at least.
                Bytes place = before;
                place.resize(size);
                expected.resize(size);
                const Results results = run({name, {place, operand}, 1, {}, {0}}, memory);
                if (!check(results.value == Bytes{uint8_t(value != 0)} &&
                               results.places[0] == (value ? expected : place),
                           name))
                    return;
            }
            const Bytes distance = random_numbers.bytes(size);
            const uint64_t index = get(distance, 0, size) % bits;
            for (const std::string kind : {"", "andset", "andreset", "andcomplement"})
            {
                const uint64_t bit = uint64_t(1) << index;
                const uint64_t after = kind == ""           ? value
                                       : kind == "andset"   ? value | bit
                                       : kind == "andreset" ? value & ~bit
                                                            : value ^ bit;
                Bytes expected(size);
                put(expected, 0, size, after & mask);
                const std::string name = "_bittest" + kind + end;
                const Results results = run({name, {operand, distance}, 1, {}, {0}}, memory);
                if (!check(results.value == Bytes{uint8_t(value >> index & 1)} &&
                               results.places[0] == expected,
                           name))
                    return;
            }
            // In memory, the index can lead to another word.
            const Bytes contents = random_numbers.bytes(64);
            memory.fill(contents);
            const int64_t far = int64_t(random_numbers.next() % 512) - 256;
            Bytes signed_index(size);
            put(signed_index, 0, size, uint64_t(far));
            const uint64_t from_start = uint64_t(far + 256);
            const Results results = run({"_bittestandset" + end,
                                         {address_bytes(memory_start + 32), signed_index},
                                         1,
                                         {},
                                         {}},
                                        memory);
            Bytes changed = contents;
            changed[from_start / 8] = uint8_t(changed[from_start / 8] | 1 << from_start % 8);
            if (!check(results.value ==
                               Bytes{uint8_t(contents[from_start / 8] >> from_start % 8 & 1)} &&
                           memory.read(64) == changed,
                       "a bit in memory"))
                return;
        }
}

void test_refusals()
{
    Memory memory;
    const Bytes four(4), eight(8), vector(16);
    const std::vector<Use> uses = {{"_mm_unknown_function", {vector, vector}, 16, {}, {}},
                                   {"something", {}, 8, {}, {}},
                                   // Arguments of other sizes, or too few of them.
                                   {"_mm_add_epi8", {vector, eight}, 16, {}, {}},
                                   {"_mm_add_epi8", {vector}, 16, {}, {}},
                                   {"__ROL4__", {eight, Bytes(1)}, 8, {}, {}},
                                   {"__builtin_bswap32", {eight}, 8, {}, {}},
                                   {"__sync_fetch_and_multiply", {eight, eight}, 8, {}, {}},
                                   {"__readfsoword", {four}, 16, {}, {}},
                                   // The order of the lanes is not known.
                                   {"_mm_shuffle_epi32", {vector, Bytes(1)}, 16, {}, {}},
                                   {"_BitScanForward", {four, four}, 1, {}, {}},
                                   // It has no result, but somebody wants one.
                                   {"_mm_pause", {}, 8, {}, {}}};
    for (const Use &use : uses)
        check(!run(use, memory).has_model, use.name + " should have no model");
    for (const char *name : {"_mm_pause", "_mm_sfence", "__faststorefence", "__sync_synchronize"})
        check(run({name, {}, 0, {}, {}}, memory).has_model, std::string(name) + " changes nothing");
}
} // namespace

int main()
{
    test_numbers();
    test_vector_lanes();
    test_vector_moves();
    test_memory();
    test_bits();
    test_refusals();
    if (failures == 0)
        std::puts("symbolic helpers: all checks passed");
    return failures != 0;
}
