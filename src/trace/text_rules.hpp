#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

// What counts as a text.
namespace chernobog::trace
{
enum class TextEncoding : uint8_t
{
    utf8,
    utf16_le,
    utf16_be
};
const char *name_of(TextEncoding encoding);
std::optional<TextEncoding> find_encoding(const std::string &name);

// Fewest characters of a text. One that does not end with a zero needs more of
// them, because other data often has some characters in a row.
constexpr size_t min_characters = 4;
constexpr size_t min_open_characters = 8;

struct Character
{
    uint32_t code = 0;
    // Of its bytes. Zero when there is no character that a text can have.
    unsigned size = 0;
};
Character read_character(TextEncoding encoding, const uint8_t *bytes, size_t size);

struct TextLook
{
    size_t characters = 0;
    // Whether people write such a text: with characters of one script, and with
    // letters or digits.
    bool is_plausible = false;
};
// For bytes that `read_character` accepts.
TextLook look_at(TextEncoding encoding, const uint8_t *bytes, size_t size);

// Whether numbers of two bytes are higher than the one before, as in many tables.
// Some of a large table can be different. The numbers can also be pairs of which
// both parts ascend. They have the order of the encoding.
bool do_ascend(TextEncoding encoding, const uint8_t *bytes, size_t size);

// The characters in UTF-8.
std::string to_utf8(TextEncoding encoding, const uint8_t *bytes, size_t size);
} // namespace chernobog::trace
