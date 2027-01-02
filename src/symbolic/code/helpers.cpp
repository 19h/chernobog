#include "helpers.hpp"
#include <functional>
#include <tuple>

namespace chernobog::symbolic
{
namespace
{
// Thrown before any step was added.
struct NoModel
{
};

bool starts_with(const std::string &text, const char *start) { return text.rfind(start, 0) == 0; }

bool ends_with(const std::string &text, const std::string &end)
{
    return text.size() >= end.size() &&
           text.compare(text.size() - end.size(), end.size(), end) == 0;
}

bool remove_start(std::string &text, const std::string &start)
{
    if (text.rfind(start, 0) != 0)
        return false;
    text.erase(0, start.size());
    return true;
}

class Helper
{
  public:
    Helper(Builder &builder, const HelperUse &use) : b_(builder), use_(use) {}

    // A step with any bits, or `Step::none`.
    uint32_t run()
    {
        const std::string &name = use_.name;
        if (starts_with(name, "__readfs") || starts_with(name, "__readgs"))
            return b_.load(find_segment_address(name[6]), read_width(name.substr(8)));
        if (starts_with(name, "__writefs") || starts_with(name, "__writegs"))
        {
            const uint32_t bits = read_width(name.substr(9));
            require(value(1), bits);
            b_.store(find_segment_address(name[7]), value(1));
            return Step::none;
        }
        if (starts_with(name, "_Interlocked"))
            return run_interlocked(name.substr(12));
        if (starts_with(name, "_BitScan"))
            return scan_bits(name.substr(8));
        if (starts_with(name, "_bittest"))
            return test_bit(name.substr(8));
        for (const char *start : {"__sync_", "__atomic_"})
            if (starts_with(name, start))
                return run_atomic(name.substr(std::string(start).size()));
        if (starts_with(name, "__ROL") || starts_with(name, "__ROR"))
        {
            expect(name.size() == 8 && ends_with(name, "__"));
            require(value(0), uint32_t(name[5] - '0') * 8);
            return rotate(name[4] == 'L');
        }
        for (const auto &[start, is_left] :
             {std::pair("__builtin_rotateleft", true), std::pair("__builtin_rotateright", false)})
            if (starts_with(name, start))
            {
                require_size(name.substr(std::string(start).size()));
                return rotate(is_left);
            }
        if (starts_with(name, "_byteswap_"))
            return swap_bytes(value(0));
        if (starts_with(name, "__builtin_bswap"))
        {
            require_size(name.substr(std::string("__builtin_bswap").size()));
            return swap_bytes(value(0));
        }
        if (name == "__popcnt" || name == "__popcnt16" || name == "__popcnt64" ||
            name == "__builtin_popcount" || name == "__builtin_popcountll")
            return b_.calculate(Op::ones, value(0));
        for (const char *known : {"__lzcnt", "__lzcnt16", "__lzcnt32", "__lzcnt64"})
            if (name == known)
                return b_.calculate(Op::leading_zeros, value(0));
        for (const auto &[part, op] :
             {std::pair("tzcnt_u", Op::trailing_zeros), std::pair("lzcnt_u", Op::leading_zeros)})
            for (const char *start : {"_", "__"})
                if (starts_with(name, (std::string(start) + part).c_str()))
                {
                    require_size(name.substr(std::string(start).size() + std::string(part).size()));
                    return b_.calculate(op, value(0));
                }
        // These tell the processor something, and change nothing.
        for (const char *hint : {"_mm_pause", "_mm_lfence", "_mm_sfence", "_mm_mfence",
                                 "_mm_prefetch", "_m_prefetchw", "__nop", "__faststorefence"})
            if (name == hint)
                return Step::none;
        // FBSTP stores ten bytes with decimal digits.
        if (name == "__FBSTP__")
        {
            const uint32_t address = find_address(0);
            b_.store(address, b_.named(80, name, {value(1)}));
            return Step::none;
        }
        for (const auto &[prefix, bits] : {std::pair("_mm_", 128u), std::pair("_mm256_", 256u)})
            if (starts_with(name, prefix))
            {
                width_ = bits;
                return run_vector(name.substr(std::string(prefix).size()));
            }
        throw NoModel();
    }

  private:
    static void expect(bool condition)
    {
        if (!condition)
            throw NoModel();
    }
    void require(uint32_t step, uint32_t bits) const { expect(b_.bits_of(step) == bits); }
    // The end of the name of the function has the bits of the first argument.
    void require_size(const std::string &bits) const
    {
        expect(bits == std::to_string(b_.bits_of(value(0))));
    }

    uint32_t value(size_t index) const
    {
        expect(index < use_.arguments.size() && use_.arguments[index].value != Step::none);
        return use_.arguments[index].value;
    }
    uint32_t find_address(size_t index) const
    {
        const uint32_t step = value(index);
        require(step, b_.code().address_bits);
        return step;
    }
    std::optional<uint64_t> find_constant(size_t index) const
    {
        return b_.find_constant(value(index));
    }
    uint64_t require_constant(size_t index) const
    {
        const std::optional<uint64_t> found = find_constant(index);
        expect(found.has_value());
        return *found;
    }

    static uint32_t read_width(const std::string &text)
    {
        for (const auto &[name, bits] : {std::pair("byte", 8u), std::pair("word", 16u),
                                         std::pair("dword", 32u), std::pair("qword", 64u)})
            if (text == name)
                return bits;
        throw NoModel();
    }

    uint32_t find_segment_address(char segment)
    {
        const std::optional<Place> &base = segment == 'f' ? use_.fs_base : use_.gs_base;
        expect(base.has_value());
        const uint32_t offset = value(0);
        const uint32_t bits = b_.code().address_bits;
        // 32 bits of an offset are a number with a sign.
        return b_.calculate(Op::add, b_.read(*base), b_.resize_signed(offset, bits));
    }

    uint32_t run_interlocked(std::string name)
    {
        for (const char *size : {"8", "16", "64"})
            if (name.size() > std::string(size).size() && ends_with(name, size))
            {
                name.resize(name.size() - std::string(size).size());
                break;
            }
        const uint32_t address = find_address(0);
        if (name == "Increment" || name == "Decrement")
        {
            expect(use_.bits != 0);
            const uint32_t old = b_.load(address, use_.bits);
            const uint32_t result = b_.calculate(name == "Increment" ? Op::add : Op::subtract, old,
                                                 b_.number(use_.bits, 1));
            b_.store(address, result);
            return result;
        }
        if (name == "CompareExchange")
            return compare_and_swap(address, value(2), value(1));
        if (name == "Exchange")
            return update(address, "", false);
        // Whether the result is the new contents.
        for (const auto &[start, op, gives_new] :
             {std::tuple("ExchangeAdd", "add", false), std::tuple("Add", "add", true),
              std::tuple("Sub", "sub", true), std::tuple("And", "and", false),
              std::tuple("Or", "or", false), std::tuple("Xor", "xor", false)})
            if (name == start)
                return update(address, op, gives_new);
        throw NoModel();
    }

    // The rest of `__sync_fetch_and_add`, `__atomic_exchange_n` and the like.
    uint32_t run_atomic(std::string name)
    {
        if (name == "synchronize")
            return Step::none;
        const uint32_t address = find_address(0);
        if (name == "val_compare_and_swap")
            return compare_and_swap(address, value(1), value(2));
        if (name == "bool_compare_and_swap")
        {
            const uint32_t expected = value(1);
            const uint32_t old = compare_and_swap(address, expected, value(2));
            return b_.calculate(Op::equal, old, expected);
        }
        if (name == "lock_test_and_set" || name == "exchange_n")
            return update(address, "", false);
        if (name == "load_n")
        {
            expect(use_.bits != 0);
            return b_.load(address, use_.bits);
        }
        if (name == "store_n")
        {
            b_.store(address, value(1));
            return Step::none;
        }
        if (remove_start(name, "fetch_and_") || remove_start(name, "fetch_"))
            return update(address, name, false);
        for (const char *end : {"_and_fetch", "_fetch"})
            if (ends_with(name, end))
            {
                name.resize(name.size() - std::string(end).size());
                return update(address, name, true);
            }
        throw NoModel();
    }

    uint32_t compare_and_swap(uint32_t address, uint32_t expected, uint32_t replacement)
    {
        const uint32_t bits = b_.bits_of(replacement);
        require(expected, bits);
        const uint32_t old = b_.load(address, bits);
        const uint32_t is_equal = b_.calculate(Op::equal, old, expected);
        b_.store(address, b_.choose(is_equal, replacement, old));
        return old;
    }

    // Stores the result of an operation with the second argument, or that argument. Returns
    // the new contents or the old ones.
    uint32_t update(uint32_t address, const std::string &operation, bool gives_new)
    {
        const uint32_t operand = value(1);
        const uint32_t old = b_.load(address, b_.bits_of(operand));
        uint32_t result = operand;
        if (operation == "nand")
            result = b_.calculate(Op::bit_not, b_.calculate(Op::bit_and, old, operand));
        else if (!operation.empty())
        {
            std::optional<Op> op;
            for (const auto &[name, found] :
                 {std::pair("add", Op::add), std::pair("sub", Op::subtract),
                  std::pair("and", Op::bit_and), std::pair("or", Op::bit_or),
                  std::pair("xor", Op::bit_xor)})
                if (operation == name)
                    op = found;
            expect(op.has_value());
            result = b_.calculate(*op, old, operand);
        }
        b_.store(address, result);
        return gives_new ? result : old;
    }

    // The register does not change when no bit is set.
    uint32_t scan_bits(const std::string &name)
    {
        const bool is_forward = starts_with(name, "Forward");
        expect(is_forward || starts_with(name, "Reverse"));
        expect(!use_.arguments.empty() && use_.arguments[0].place);
        const Place place = *use_.arguments[0].place;
        const uint32_t operand = value(1);
        const uint32_t bits = b_.bits_of(operand);
        expect(place.size * 8 >= bits);
        const uint32_t is_empty = b_.is_zero(operand);
        const uint32_t index = is_forward ? b_.calculate(Op::trailing_zeros, operand)
                                          : b_.calculate(Op::subtract, b_.number(bits, bits - 1),
                                                         b_.calculate(Op::leading_zeros, operand));
        b_.write(place.offset,
                 b_.choose(is_empty, b_.read(place), b_.resize(index, place.size * 8)));
        return b_.invert(is_empty);
    }

    uint32_t test_bit(std::string name)
    {
        remove_start(name, "and");
        uint32_t bits = 32;
        if (ends_with(name, "64"))
        {
            bits = 64;
            name.resize(name.size() - 2);
        }
        expect(name.empty() || name == "set" || name == "reset" || name == "complement");
        const uint32_t index = value(1);
        const uint32_t distance =
            b_.calculate(Op::bit_and, index, b_.number(b_.bits_of(index), bits - 1));
        uint32_t whole, address = Step::none;
        const std::optional<Place> &place = use_.arguments[0].place;
        if (place)
        {
            bits = place->size * 8;
            whole = b_.read(*place);
        }
        else
        {
            // The index can lead to other words in both directions.
            const uint32_t address_bits = b_.code().address_bits;
            const uint32_t words =
                b_.calculate(Op::shift_right_signed, index, b_.number(8, bits == 64 ? 6 : 5));
            address =
                b_.calculate(Op::add, find_address(0),
                             b_.calculate(Op::shift_left, b_.resize_signed(words, address_bits),
                                          b_.number(8, bits == 64 ? 3 : 2)));
            whole = b_.load(address, bits);
        }
        const uint32_t result = b_.extract(b_.calculate(Op::shift_right, whole, distance), 0, 1);
        if (name.empty())
            return result;
        const uint32_t mask = b_.calculate(Op::shift_left, b_.number(bits, 1), distance);
        const uint32_t changed =
            name == "set" ? b_.calculate(Op::bit_or, whole, mask)
            : name == "complement"
                ? b_.calculate(Op::bit_xor, whole, mask)
                : b_.calculate(Op::bit_and, whole, b_.calculate(Op::bit_not, mask));
        if (place)
            b_.write(place->offset, changed);
        else
            b_.store(address, changed);
        return result;
    }

    uint32_t rotate(bool is_left)
    {
        const uint32_t operand = value(0);
        const uint32_t bits = b_.bits_of(operand);
        const uint32_t distance =
            b_.calculate(Op::bit_and, b_.resize(value(1), 8), b_.number(8, bits - 1));
        // Nothing is left of the other half when the distance is zero.
        const uint32_t rest = b_.calculate(Op::subtract, b_.number(8, bits), distance);
        const uint32_t up = b_.calculate(Op::shift_left, operand, is_left ? distance : rest);
        const uint32_t down = b_.calculate(Op::shift_right, operand, is_left ? rest : distance);
        return b_.calculate(Op::bit_or, up, down);
    }

    uint32_t swap_bytes(uint32_t operand)
    {
        const uint32_t bits = b_.bits_of(operand);
        expect(bits % 16 == 0);
        uint32_t result = b_.extract(operand, 0, 8);
        for (uint32_t at = 8; at < bits; at += 8)
            result = b_.join(result, b_.extract(operand, at, 8));
        return result;
    }

    // Vectors.

    uint32_t lane(uint32_t vector, uint32_t index, uint32_t bits)
    {
        return b_.extract(vector, index * bits, bits);
    }
    // Joins what `make` returns for each lane, the lowest one first.
    uint32_t each_lane(uint32_t count, const std::function<uint32_t(uint32_t)> &make)
    {
        uint32_t result = make(0);
        for (uint32_t index = 1; index < count; ++index)
        {
            const uint32_t high = make(index);
            result = b_.join(high, result);
        }
        return result;
    }
    uint32_t mask_of(uint32_t condition, uint32_t bits)
    {
        return b_.resize_signed(condition, bits);
    }
    uint32_t vector(size_t index) const
    {
        const uint32_t step = value(index);
        require(step, width_);
        return step;
    }

    // Splits "cmpeq_epi8" into its operation and the bits of its lanes.
    static bool split(std::string &name, uint32_t &bits, bool &is_signed)
    {
        for (const auto &[end, size, has_sign] :
             {std::tuple("_epi8", 8u, true), std::tuple("_epi16", 16u, true),
              std::tuple("_epi32", 32u, true), std::tuple("_epi64", 64u, true),
              std::tuple("_epu8", 8u, false), std::tuple("_epu16", 16u, false),
              std::tuple("_epu32", 32u, false), std::tuple("_epi64x", 64u, true),
              std::tuple("_ps", 32u, false), std::tuple("_pd", 64u, false)})
            if (ends_with(name, end))
            {
                name.resize(name.size() - std::string(end).size());
                bits = size;
                is_signed = has_sign;
                return true;
            }
        return false;
    }

    uint32_t run_vector(std::string name)
    {
        if (const std::optional<uint32_t> result = move_vector(name))
            return *result;
        for (const char *end : {"_si128", "_si256", "_ps", "_pd"})
            if (ends_with(name, end))
            {
                const std::string op = name.substr(0, name.size() - std::string(end).size());
                if (op == "and")
                    return b_.calculate(Op::bit_and, vector(0), vector(1));
                if (op == "or")
                    return b_.calculate(Op::bit_or, vector(0), vector(1));
                if (op == "xor")
                    return b_.calculate(Op::bit_xor, vector(0), vector(1));
                if (op == "andnot")
                    return b_.calculate(Op::bit_and, b_.calculate(Op::bit_not, vector(0)),
                                        vector(1));
                if (op == "slli" || op == "srli" || op == "bslli" || op == "bsrli")
                    return shift_bytes(ends_with(op, "slli"));
            }
        uint32_t bits = 0;
        bool is_signed = false;
        expect(split(name, bits, is_signed));
        return run_lanes(name, bits, is_signed);
    }

    // Everything that only moves whole parts, or nothing when it does something else.
    std::optional<uint32_t> move_vector(const std::string &name)
    {
        const auto is_one_of = [&](std::initializer_list<const char *> names)
        {
            for (const char *each : names)
                if (name == each)
                    return true;
            return false;
        };
        if (is_one_of({"load_si128", "loadu_si128", "lddqu_si128", "load_ps", "loadu_ps", "load_pd",
                       "loadu_pd", "load_si256", "loadu_si256", "lddqu_si256",
                       "stream_load_si128"}))
            return b_.load(find_address(0), width_);
        if (is_one_of({"loadl_epi64", "load_sd"}))
            return b_.resize(b_.load(find_address(0), 64), width_);
        if (name == "load_ss")
            return b_.resize(b_.load(find_address(0), 32), width_);
        // The other half stays, although the arguments may not have it.
        if (is_one_of({"loadh_ps", "loadh_pd", "loadl_ps", "loadl_pd"}))
        {
            const bool is_high = name[4] == 'h';
            const size_t last = use_.arguments.size() - 1;
            uint32_t old = Step::none;
            if (use_.arguments.size() == 2)
                old = vector(0);
            else if (use_.destination && use_.destination->size == 16)
                old = b_.read(*use_.destination);
            expect(old != Step::none);
            const uint32_t loaded = b_.load(find_address(last), 64);
            return is_high ? b_.join(loaded, b_.extract(old, 0, 64))
                           : b_.join(b_.extract(old, 64, 64), loaded);
        }
        if (is_one_of({"store_si128", "storeu_si128", "stream_si128", "store_ps", "storeu_ps",
                       "stream_ps", "store_pd", "storeu_pd", "stream_pd", "store_si256",
                       "storeu_si256", "stream_si256"}))
        {
            b_.store(find_address(0), vector(1));
            return Step::none;
        }
        if (is_one_of({"storel_epi64", "storel_pd", "storel_pi", "store_sd"}))
        {
            b_.store(find_address(0), b_.extract(vector(1), 0, 64));
            return Step::none;
        }
        if (is_one_of({"storeh_pd", "storeh_pi", "storeh_ps"}))
        {
            b_.store(find_address(0), b_.extract(vector(1), 64, 64));
            return Step::none;
        }
        if (is_one_of({"cvtsi32_si128", "cvtsi64_si128", "cvtsi64x_si128"}))
            return b_.resize(value(0), width_);
        if (is_one_of({"cvtsi128_si32", "cvtsi128_si64", "cvtsi128_si64x"}))
            return b_.extract(vector(0), 0, name == "cvtsi128_si32" ? 32 : 64);
        if (is_one_of({"setzero_si128", "setzero_ps", "setzero_pd", "setzero_si256"}))
            return b_.number(Number(width_));
        if (name == "movehl_ps")
            return b_.join(b_.extract(vector(0), 64, 64), b_.extract(vector(1), 64, 64));
        if (name == "movelh_ps")
            return b_.join(b_.extract(vector(1), 0, 64), b_.extract(vector(0), 0, 64));
        if (name == "move_epi64")
            return b_.resize(b_.extract(vector(0), 0, 64), width_);
        return std::nullopt;
    }

    // By bytes, in each 128 bits.
    uint32_t shift_bytes(bool is_left)
    {
        const uint32_t operand = vector(0);
        const uint32_t distance =
            b_.calculate(Op::shift_left, b_.resize(value(1), 16), b_.number(8, 3));
        return each_lane(width_ / 128,
                         [&](uint32_t index)
                         {
                             return b_.calculate(is_left ? Op::shift_left : Op::shift_right,
                                                 lane(operand, index, 128), distance);
                         });
    }

    uint32_t saturate(uint32_t a, uint32_t bits, bool is_signed)
    {
        // `a` is a number with a sign and has more bits.
        const uint32_t from = b_.bits_of(a);
        Number least(from), most(from);
        if (is_signed)
        {
            most = zero_extend(Number(bits, (uint64_t(1) << (bits - 1)) - 1), from);
            least = bit_not(most);
        }
        else
            most = zero_extend(Number::ones(bits), from);
        const uint32_t high = b_.number(most), low = b_.number(least);
        const uint32_t cut = b_.choose(b_.calculate(Op::less, high, a), high,
                                       b_.choose(b_.calculate(Op::less, a, low), low, a));
        return b_.extract(cut, 0, bits);
    }

    uint32_t run_lanes(const std::string &name, uint32_t bits, bool is_signed)
    {
        const uint32_t count = width_ / bits;
        const auto calculate_lanes = [&](const std::function<uint32_t(uint32_t, uint32_t)> &make)
        {
            const uint32_t a = vector(0), b = vector(1);
            return each_lane(count, [&](uint32_t index)
                             { return make(lane(a, index, bits), lane(b, index, bits)); });
        };
        const bool is_integer = !ends_with(use_.name, "_ps") && !ends_with(use_.name, "_pd");
        if (starts_with(name, "unpack"))
            return unpack(name == "unpackhi", bits);
        if (name == "movemask")
        {
            const uint32_t operand = vector(0);
            return b_.resize(each_lane(count, [&](uint32_t index)
                                       { return b_.extract(operand, index * bits + bits - 1, 1); }),
                             32);
        }
        if (name == "shuffle" && bits != 8)
            return shuffle(bits, is_integer);
        expect(is_integer);
        if (name == "shufflelo" || name == "shufflehi")
            return shuffle_half(name == "shufflehi");
        if (name == "add" || name == "sub" || name == "mullo")
            return calculate_lanes(
                [&](uint32_t a, uint32_t b)
                {
                    return b_.calculate(name == "add"   ? Op::add
                                        : name == "sub" ? Op::subtract
                                                        : Op::multiply,
                                        a, b);
                });
        if (name == "adds" || name == "subs")
            return calculate_lanes(
                [&](uint32_t a, uint32_t b)
                {
                    const auto extend = [&](uint32_t step)
                    {
                        return is_signed ? b_.resize_signed(step, bits + 8)
                                         : b_.resize(step, bits + 8);
                    };
                    const uint32_t left = extend(a), right = extend(b);
                    return saturate(
                        b_.calculate(name == "adds" ? Op::add : Op::subtract, left, right), bits,
                        is_signed);
                });
        if (name == "cmpeq")
            return calculate_lanes([&](uint32_t a, uint32_t b)
                                   { return mask_of(b_.calculate(Op::equal, a, b), bits); });
        if (name == "cmpgt")
            return calculate_lanes([&](uint32_t a, uint32_t b)
                                   { return mask_of(b_.calculate(Op::less, b, a), bits); });
        if (name == "min" || name == "max")
            return calculate_lanes(
                [&](uint32_t a, uint32_t b)
                {
                    const uint32_t is_smaller =
                        b_.calculate(is_signed ? Op::less : Op::below, a, b);
                    return name == "min" ? b_.choose(is_smaller, a, b)
                                         : b_.choose(is_smaller, b, a);
                });
        if (name == "mul" && bits == 32)
        {
            const uint32_t a = vector(0), b = vector(1);
            return each_lane(width_ / 64,
                             [&](uint32_t index)
                             {
                                 const auto extend = [&](uint32_t from)
                                 {
                                     const uint32_t part = lane(from, index * 2, 32);
                                     return is_signed ? b_.resize_signed(part, 64)
                                                      : b_.resize(part, 64);
                                 };
                                 const uint32_t left = extend(a), right = extend(b);
                                 return b_.calculate(Op::multiply, left, right);
                             });
        }
        for (const auto &[start, op] :
             {std::pair("sll", Op::shift_left), std::pair("srl", Op::shift_right),
              std::pair("sra", Op::shift_right_signed)})
            if (name == start || name == std::string(start) + "i")
                return shift_lanes(op, bits);
        if (name == "packs" || name == "packus")
            return pack(bits, name == "packs");
        if (name == "insert" || name == "extract")
            return access_lane(name == "insert", bits);
        if (name == "set1")
        {
            const uint32_t part = b_.extract(value(0), 0, bits);
            return each_lane(count, [&](uint32_t) { return part; });
        }
        if (name == "shuffle")
            return shuffle_bytes();
        throw NoModel();
    }

    uint32_t shift_lanes(Op op, uint32_t bits)
    {
        const uint32_t operand = vector(0);
        uint32_t distance = value(1);
        if (b_.bits_of(distance) > 64)
            distance = b_.extract(distance, 0, 64);
        return each_lane(width_ / bits, [&](uint32_t index)
                         { return b_.calculate(op, lane(operand, index, bits), distance); });
    }

    // Takes lanes of both operands in turn, in each 128 bits.
    uint32_t unpack(bool is_high, uint32_t bits)
    {
        const uint32_t a = vector(0), b = vector(1);
        const uint32_t half = 64 / bits;
        return each_lane(width_ / bits,
                         [&](uint32_t index)
                         {
                             const uint32_t part = index / (half * 2) * half * 2;
                             const uint32_t from =
                                 part + index % (half * 2) / 2 + (is_high ? half : 0);
                             return lane(index % 2 ? b : a, from, bits);
                         });
    }

    uint32_t shuffle(uint32_t bits, bool is_integer)
    {
        const uint32_t a = vector(0);
        expect(bits == 32 || !is_integer);
        const uint32_t b = is_integer ? a : vector(1);
        const uint64_t order = require_constant(is_integer ? 1 : 2);
        const uint32_t lanes = 128 / bits;
        return each_lane(width_ / bits,
                         [&](uint32_t index)
                         {
                             const uint32_t part = index / lanes * lanes, at = index % lanes;
                             const uint32_t from = bits == 32 ? uint32_t(order >> (at * 2) & 3)
                                                              : uint32_t(order >> index & 1);
                             return lane(at < lanes / 2 ? a : b, part + from, bits);
                         });
    }

    uint32_t shuffle_half(bool is_high)
    {
        const uint32_t operand = vector(0);
        const uint64_t order = require_constant(1);
        return each_lane(width_ / 16,
                         [&](uint32_t index)
                         {
                             const uint32_t at = index % 8, first = is_high ? 4 : 0;
                             uint32_t from = index;
                             if (at >= first && at < first + 4)
                                 from =
                                     index - at + first + uint32_t(order >> ((at - first) * 2) & 3);
                             return lane(operand, from, 16);
                         });
    }

    uint32_t shuffle_bytes()
    {
        const uint32_t operand = vector(0), order = vector(1);
        return each_lane(
            width_ / 8,
            [&](uint32_t index)
            {
                const uint32_t control = lane(order, index, 8);
                const uint32_t distance =
                    b_.join(b_.join(b_.number(1, 0), b_.extract(control, 0, 4)), b_.number(3, 0));
                const uint32_t moved =
                    b_.calculate(Op::shift_right, lane(operand, index / 16, 128), distance);
                return b_.choose(b_.extract(control, 7, 1), b_.number(8, 0),
                                 b_.extract(moved, 0, 8));
            });
    }

    // Makes lanes of half the size. For each 128 bits, those of the first operand come first.
    uint32_t pack(uint32_t bits, bool is_signed)
    {
        const uint32_t a = vector(0), b = vector(1);
        const uint32_t lanes = 128 / bits;
        return each_lane(width_ / bits * 2,
                         [&](uint32_t index)
                         {
                             const uint32_t part = index / (lanes * 2) * lanes;
                             const uint32_t at = index % (lanes * 2);
                             return saturate(lane(at < lanes ? a : b, part + at % lanes, bits),
                                             bits / 2, is_signed);
                         });
    }

    uint32_t access_lane(bool is_insert, uint32_t bits)
    {
        const uint32_t operand = vector(0);
        const uint32_t count = width_ / bits;
        const uint64_t index = require_constant(is_insert ? 2 : 1) % count;
        if (!is_insert)
            return lane(operand, uint32_t(index), bits);
        const uint32_t part = b_.resize(value(1), bits);
        return each_lane(count,
                         [&](uint32_t at) { return at == index ? part : lane(operand, at, bits); });
    }

    Builder &b_;
    const HelperUse &use_;
    // Of a vector.
    uint32_t width_ = 0;
};
} // namespace

std::optional<uint32_t> add_helper(Builder &builder, const HelperUse &use)
{
    const size_t steps = builder.count();
    try
    {
        const uint32_t result = Helper(builder, use).run();
        if (use.bits == 0)
            return Step::none;
        if (result == Step::none)
            throw NoModel();
        return builder.resize(result, use.bits);
    }
    catch (const NoModel &)
    {
        builder.remove_from(steps);
        return std::nullopt;
    }
}
} // namespace chernobog::symbolic
