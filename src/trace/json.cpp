#include "json.hpp"
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// More than anybody needs, and little enough for the stack.
constexpr unsigned deepest = 32;

class Parser
{
  public:
    explicit Parser(const std::string &text) : text_(text) {}

    Value parse()
    {
        Value value = read_value(0);
        skip_space();
        if (at_ != text_.size())
            fail("something follows the value");
        return value;
    }

  private:
    [[noreturn]] void fail(const std::string &reason) const
    {
        throw std::invalid_argument("JSON, character " + std::to_string(at_ + 1) + ": " + reason);
    }
    char peek() const { return at_ < text_.size() ? text_[at_] : '\0'; }
    void skip_space()
    {
        while (at_ < text_.size() && (text_[at_] == ' ' || text_[at_] == '\t' ||
                                      text_[at_] == '\n' || text_[at_] == '\r'))
            ++at_;
    }
    bool take(char wanted)
    {
        skip_space();
        if (at_ >= text_.size() || text_[at_] != wanted)
            return false;
        ++at_;
        return true;
    }
    bool take_word(const char *word)
    {
        const std::string wanted = word;
        if (text_.compare(at_, wanted.size(), wanted))
            return false;
        at_ += wanted.size();
        return true;
    }

    Value read_value(unsigned depth)
    {
        if (depth > deepest)
            fail("it is nested too deeply");
        skip_space();
        const char first = peek();
        if (first == '{')
            return read_object(depth);
        if (first == '[')
            return read_list(depth);
        if (first == '"')
            return Value::text(read_text());
        if (first >= '0' && first <= '9')
            return read_number();
        if (first == '-')
            fail("numbers cannot be negative");
        if (take_word("true"))
            return Value::boolean(true);
        if (take_word("false"))
            return Value::boolean(false);
        if (take_word("null"))
            return {};
        fail(at_ == text_.size() ? "a value is missing" : "this is not a value");
    }

    Value read_object(unsigned depth)
    {
        ++at_;
        Value object = Value::object();
        if (take('}'))
            return object;
        do
        {
            skip_space();
            if (peek() != '"')
                fail("a name in quotation marks is missing");
            const std::string name = read_text();
            if (object.find(name))
                fail("\"" + name + "\" is there twice");
            if (!take(':'))
                fail("\":\" is missing");
            object.set(name, read_value(depth + 1));
        } while (take(','));
        if (!take('}'))
            fail("\"}\" is missing");
        return object;
    }

    Value read_list(unsigned depth)
    {
        ++at_;
        Value list = Value::list();
        if (take(']'))
            return list;
        do
            list.push(read_value(depth + 1));
        while (take(','));
        if (!take(']'))
            fail("\"]\" is missing");
        return list;
    }

    Value read_number()
    {
        const bool starts_with_zero = peek() == '0';
        const size_t begin = at_;
        uint64_t value = 0;
        const auto read_digits = [&]
        {
            for (; peek() >= '0' && peek() <= '9'; ++at_)
            {
                const uint64_t digit = uint64_t(peek() - '0');
                if (value > (~uint64_t(0) - digit) / 10)
                    fail("the number is too large");
                value = value * 10 + digit;
            }
        };
        read_digits();
        if (starts_with_zero && at_ - begin > 1)
            fail("a number starts with zero");
        const bool is_whole = peek() != '.';
        if (!is_whole)
        {
            const size_t point = at_++;
            read_digits();
            if (at_ - point != 4)
                fail("numbers must be whole or have three decimal places");
        }
        if (peek() == 'e' || peek() == 'E')
            fail("numbers cannot have an exponent");
        return is_whole ? Value::number(value) : Value::thousandths(value);
    }

    unsigned read_hex()
    {
        unsigned code = 0;
        for (unsigned digit = 0; digit < 4; ++digit, ++at_)
        {
            const char character = peek();
            const char low = char(character | 0x20);
            if (character >= '0' && character <= '9')
                code = code * 16 + unsigned(character - '0');
            else if (low >= 'a' && low <= 'f')
                code = code * 16 + unsigned(low - 'a' + 10);
            else
                fail("four hexadecimal digits are missing");
        }
        return code;
    }

    // What follows "\u", as UTF-8.
    void read_escaped_code(std::string &out)
    {
        uint32_t code = read_hex();
        if (code >= 0xdc00 && code < 0xe000)
            fail("half of a character is missing");
        if (code >= 0xd800 && code < 0xdc00)
        {
            const uint32_t low = take_word("\\u") ? read_hex() : 0;
            if (low < 0xdc00 || low >= 0xe000)
                fail("half of a character is missing");
            code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        }
        if (code < 0x80)
        {
            out += char(code);
            return;
        }
        const unsigned follow = code < 0x800 ? 1 : code < 0x10000 ? 2 : 3;
        constexpr uint8_t leads[] = {0, 0xc0, 0xe0, 0xf0};
        out += char(leads[follow] | code >> (6 * follow));
        for (unsigned left = follow; left-- > 0;)
            out += char(0x80 | (code >> (6 * left) & 0x3f));
    }

    std::string read_text()
    {
        ++at_;
        std::string out;
        for (;;)
        {
            if (at_ >= text_.size())
                fail("a quotation mark is missing");
            const char character = text_[at_++];
            if (character == '"')
                break;
            if (uint8_t(character) < 0x20)
                fail("a control character is not escaped");
            if (character != '\\')
            {
                out += character;
                continue;
            }
            const char kind = peek();
            ++at_;
            constexpr char plain[] = "\"\\/bfnrt", meaning[] = "\"\\/\b\f\n\r\t";
            const std::string known(plain);
            if (const size_t which = known.find(kind); kind && which != std::string::npos)
                out += meaning[which];
            else if (kind == 'u')
                read_escaped_code(out);
            else
                fail("this escape does not exist");
        }
        if (!is_utf8({out.data(), out.size()}))
            fail("the text is not UTF-8");
        return out;
    }

    const std::string &text_;
    size_t at_ = 0;
};
} // namespace

Value parse_json(const std::string &text) { return Parser(text).parse(); }
} // namespace chernobog::trace
