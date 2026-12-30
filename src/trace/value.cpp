#include "value.hpp"
#include "sha256.hpp"
#include <optional>

namespace chernobog::trace
{
namespace
{
constexpr char digits[] = "0123456789abcdef";

void append_quoted(const std::string &text, std::string &out)
{
    // Messages of the system can have another encoding, which JSON does not
    // allow.
    std::optional<bool> is_valid;
    out += '"';
    for (const char character : text)
    {
        const uint8_t code = uint8_t(character);
        if (code >= 0x80)
        {
            if (!is_valid)
                is_valid = is_utf8({text.data(), text.size()});
            out += *is_valid ? character : '?';
            continue;
        }
        if (character == '"' || character == '\\')
            out += '\\';
        if (code < 0x20)
        {
            out += "\\u00";
            out += digits[code >> 4];
            out += digits[code & 15];
        }
        else
            out += character;
    }
    out += '"';
}

// Names and details come from a file. They must not control a terminal.
void append_printable(const std::string &text, std::string &out)
{
    for (size_t at = 0; at < text.size(); ++at)
    {
        const uint8_t code = uint8_t(text[at]);
        const uint8_t next = at + 1 < text.size() ? uint8_t(text[at + 1]) : 0;
        // The second group is U+0080 to U+009F.
        if (code < 0x20 || code == 0x7f || (code == 0xc2 && next < 0xa0))
        {
            out += "\\x";
            out += digits[code >> 4];
            out += digits[code & 15];
        }
        else
            out += text[at];
    }
}
} // namespace

Value Value::address(uint64_t value)
{
    char text[18];
    size_t at = sizeof text;
    do
        text[--at] = digits[value & 15];
    while (value >>= 4);
    text[--at] = 'x';
    text[--at] = '0';
    return Value::text({text + at, sizeof text - at});
}

Value Value::bytes(Bytes bytes) { return text(to_hex(bytes)); }

std::string Value::Thousandths::text() const
{
    const std::string places = std::to_string(1000 + count % 1000);
    return std::to_string(count / 1000) + '.' + places.substr(1);
}

const Value *Value::find(const std::string &name) const
{
    if (const Object *object = members())
        for (const auto &member : *object)
            if (member.first == name)
                return &member.second;
    return nullptr;
}

void Value::append_json(std::string &out) const
{
    if (const bool *flag = std::get_if<bool>(&content_))
        out += *flag ? "true" : "false";
    else if (const uint64_t *value = std::get_if<uint64_t>(&content_))
        out += std::to_string(*value);
    else if (const Thousandths *decimal = std::get_if<Thousandths>(&content_))
        out += decimal->text();
    else if (const std::string *text = std::get_if<std::string>(&content_))
        append_quoted(*text, out);
    else if (const List *list = items())
    {
        out += '[';
        for (const Value &item : *list)
        {
            if (&item != &list->front())
                out += ',';
            item.append_json(out);
        }
        out += ']';
    }
    else if (const Object *object = members())
    {
        out += '{';
        for (const auto &member : *object)
        {
            if (&member != &object->front())
                out += ',';
            append_quoted(member.first, out);
            out += ':';
            member.second.append_json(out);
        }
        out += '}';
    }
    else
        out += "null";
}

std::string Value::json() const
{
    std::string out;
    append_json(out);
    return out;
}

std::string Value::plain() const
{
    std::string out;
    if (const bool *flag = std::get_if<bool>(&content_))
        out = *flag ? "yes" : "no";
    else if (const uint64_t *value = std::get_if<uint64_t>(&content_))
        out = std::to_string(*value);
    else if (const Thousandths *decimal = std::get_if<Thousandths>(&content_))
        out = decimal->text();
    else if (const std::string *text = std::get_if<std::string>(&content_))
        append_printable(*text, out);
    else if (const List *list = items())
        for (const Value &item : *list)
            out += (out.empty() ? "" : "; ") + item.plain();
    else if (const Object *object = members())
        for (const auto &member : *object)
        {
            if (!out.empty())
                out += ' ';
            append_printable(member.first, out);
            out += '=';
            // The object itself can be in a list.
            if (const List *entries = member.second.items())
                for (const Value &entry : *entries)
                    out += (&entry == &entries->front() ? "" : ",") + entry.plain();
            else
                out += member.second.plain();
        }
    else
        out = "-";
    return out;
}
} // namespace chernobog::trace
