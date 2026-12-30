#include "text_rules.hpp"
#include "common/string_recovery.h"

namespace chernobog::trace
{
namespace
{
constexpr const char *encoding_names[] = {"utf-8", "utf-16le", "utf-16be"};

// Characters that texts of every script have.
constexpr uint32_t common = 0;

// A number for the script of a character, which is the same for characters that
// texts have together.
uint32_t script_of(uint32_t code)
{
    enum : uint32_t
    {
        latin = 1,
        chinese_or_japanese,
        korean,
        first_block = 16
    };
    if (code < 0xa0 || (code >= 0x2000 && code < 0x2c00) || (code >= 0x1f000 && code < 0x1fb00) ||
        (code >= 0xfe00 && code < 0xfe10))
        return common;
    if (code < 0x250 || (code >= 0x1e00 && code < 0x1f00))
        return latin;
    if ((code >= 0x1100 && code < 0x1200) || (code >= 0x3130 && code < 0x3190) ||
        (code >= 0xac00 && code < 0xd800))
        return korean;
    if ((code >= 0x2e80 && code < 0xa000) || (code >= 0xf900 && code < 0xfb00) ||
        (code >= 0xfe30 && code < 0xfe50) || (code >= 0xff00 && code < 0xfff0) ||
        (code >= 0x20000 && code < 0x40000))
        return chinese_or_japanese;
    // Greek and Cyrillic have more than one block of 256 characters.
    if (code >= 0x1f00 && code < 0x2000)
        return first_block + 3;
    if (code >= 0x400 && code < 0x530)
        return first_block + 4;
    return first_block + (code >> 8);
}

bool is_private(uint32_t code) { return (code >= 0xe000 && code < 0xf900) || code >= 0xe0000; }

bool is_letter_or_digit(uint32_t code)
{
    return (code >= '0' && code <= '9') || ((code | 0x20) >= 'a' && (code | 0x20) <= 'z') ||
           (code >= 0xc0 && !(code >= 0x2000 && code < 0x2c00));
}

// Chinese characters that only dictionaries have.
bool is_rare(uint32_t code) { return code >= 0x3400 && code < 0x4e00; }

bool is_kana(uint32_t code) { return code >= 0x3040 && code < 0x3100; }

// Whether one character of a large script is directly behind another one in the
// order of all characters. Kana are often next to each other.
bool is_next(uint32_t code, uint32_t before)
{
    return code == before + 1 && code >= 0x1100 && !is_kana(code);
}

// Whether the bytes of a character can be two ASCII characters, or one and a zero.
// Most hiragana would be a "0" and a letter, which only hexadecimal numbers have
// often.
bool is_pair(uint32_t code)
{
    const uint32_t high = code >> 8, low = code & 0xff, letter = low | 0x20;
    if (is_kana(code))
        return letter >= 'a' && letter <= 'f';
    return high >= 0x20 && high < 0x7f && (!low || (low >= 0x20 && low < 0x7f));
}

unsigned utf8_size(uint8_t first)
{
    return first < 0x80 ? 1 : first >= 0xc2 && first < 0xe0 ? 2 : first < 0xf0 ? 3 : 4;
}
} // namespace

const char *name_of(TextEncoding encoding) { return encoding_names[size_t(encoding)]; }

std::optional<TextEncoding> find_encoding(const std::string &name)
{
    for (size_t number = 0; number < std::size(encoding_names); ++number)
        if (name == encoding_names[number])
            return TextEncoding(number);
    return std::nullopt;
}

Character read_character(TextEncoding encoding, const uint8_t *bytes, size_t size)
{
    Character result;
    if (encoding == TextEncoding::utf8)
    {
        if (!size || (bytes[0] >= 0x80 && bytes[0] < 0xc2) || bytes[0] > 0xf4)
            return {};
        result.size = utf8_size(bytes[0]);
        if (result.size > size)
            return {};
        // The bits of the first byte that belong to the character.
        result.code = result.size == 1 ? bytes[0] : bytes[0] & (0x7fu >> result.size);
        for (unsigned at = 1; at < result.size; ++at)
        {
            if ((bytes[at] & 0xc0) != 0x80)
                return {};
            result.code = result.code << 6 | (bytes[at] & 0x3f);
        }
        // No character has a longer form than it needs.
        if ((result.size == 3 && result.code < 0x800) ||
            (result.size == 4 && result.code < 0x10000))
            return {};
    }
    else
    {
        const auto unit = [&](size_t at)
        { return string_recovery::decode_unit(bytes + at, 2, encoding == TextEncoding::utf16_be); };
        if (size < 2)
            return {};
        result = {unit(0), 2};
        if (result.code >= 0xd800 && result.code < 0xdc00)
        {
            const uint32_t low = size < 4 ? 0 : unit(2);
            if (low < 0xdc00 || low >= 0xe000)
                return {};
            result = {0x10000 + ((result.code - 0xd800) << 10) + (low - 0xdc00), 4};
        }
    }
    if (!string_recovery::admissible_text_codepoint(result.code) || is_private(result.code))
        return {};
    return result;
}

TextLook look_at(TextEncoding encoding, const uint8_t *bytes, size_t size)
{
    TextLook look;
    uint32_t script = common;
    size_t letters = 0, pairs = 0, others = 0, accents = 0, steps = 0;
    uint32_t before = 0;
    bool is_mixed = false, has_rare = false;
    for (size_t at = 0; at < size;)
    {
        const Character character = read_character(encoding, bytes + at, size - at);
        if (!character.size)
            break;
        at += character.size;
        ++look.characters;
        letters += is_letter_or_digit(character.code);
        const uint32_t own = script_of(character.code);
        if (own != common)
        {
            is_mixed |= script != common && script != own;
            script = own;
        }
        // Two characters of an ASCII text that was used by twos, or one of a text with
        // the other order.
        pairs += encoding != TextEncoding::utf8 && is_pair(character.code);
        others += character.code >= 0x80;
        accents += character.code >= 0x80 && character.code < 0x100;
        steps += is_next(character.code, before);
        has_rare |= is_rare(character.code);
        before = character.code;
    }
    // Numbers of two bytes can look like characters. Small ones also have a zero as
    // their second byte, but no language has more letters with accents than others.
    const bool is_table =
        encoding != TextEncoding::utf8 &&
        (has_rare || 4 * steps > look.characters || 2 * accents > look.characters ||
         (2 * others >= look.characters && do_ascend(encoding, bytes, size)));
    look.is_plausible =
        !is_mixed && !is_table && 3 * letters >= look.characters && 2 * pairs < look.characters;
    return look;
}

bool do_ascend(TextEncoding encoding, const uint8_t *bytes, size_t size)
{
    const size_t count = size / 2;
    // How many numbers are higher than the one so many places before.
    const auto count_rising = [&](size_t distance)
    {
        const auto number = [&](size_t at)
        {
            return string_recovery::decode_unit(bytes + 2 * at, 2,
                                                encoding == TextEncoding::utf16_be);
        };
        size_t rising = 0;
        for (size_t at = distance; at < count; ++at)
            rising += number(at) > number(at - distance);
        return rising;
    };
    // Few numbers can be in order by chance.
    if (count > 1 && count_rising(1) + (count > 8 ? count / 4 : 0) >= count - 1)
        return true;
    // A table can also have pairs of numbers.
    return count >= 12 && count_rising(2) == count - 2;
}

std::string to_utf8(TextEncoding encoding, const uint8_t *bytes, size_t size)
{
    std::string text;
    for (size_t at = 0; at < size;)
    {
        const Character character = read_character(encoding, bytes + at, size - at);
        if (!character.size)
            break;
        string_recovery::append_utf8(character.code, &text);
        at += character.size;
    }
    return text;
}
} // namespace chernobog::trace
