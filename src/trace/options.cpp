#include "options.hpp"
#include "json.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
[[noreturn]] void refuse(const std::string &name, const char *wanted)
{
    throw std::invalid_argument("\"" + name + "\" must be " + wanted);
}

std::optional<uint64_t> number_of(const Value &value)
{
    if (const uint64_t *number = value.get_number())
        return *number;
    const std::string *text = value.get_text();
    return text ? parse_number(*text) : std::nullopt;
}
} // namespace

std::optional<uint64_t> parse_number(const std::string &text)
{
    const bool hexadecimal =
        text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
    const unsigned base = hexadecimal ? 16 : 10;
    if (text.empty())
        return std::nullopt;
    uint64_t value = 0;
    for (size_t at = hexadecimal ? 2 : 0; at < text.size(); ++at)
    {
        const char character = text[at];
        const char lower = char(character | 0x20);
        unsigned digit = base;
        if (character >= '0' && character <= '9')
            digit = unsigned(character - '0');
        else if (lower >= 'a' && lower <= 'f')
            digit = unsigned(lower - 'a' + 10);
        if (digit >= base || value > (~uint64_t(0) - digit) / base)
            return std::nullopt;
        value = value * base + digit;
    }
    return value;
}

std::optional<AddressRange> parse_addresses(const std::string &text)
{
    const size_t colon = text.find(':');
    const std::optional<uint64_t> first = parse_number(text.substr(0, colon));
    if (colon == std::string::npos)
        return first ? std::optional<AddressRange>({*first, *first}) : std::nullopt;
    const std::optional<uint64_t> end = parse_number(text.substr(colon + 1));
    if (!first || !end || *first >= *end)
        return std::nullopt;
    return AddressRange{*first, *end - 1};
}

std::optional<std::pair<uint64_t, uint64_t>> parse_events(const std::string &text)
{
    const size_t colon = text.find(':');
    if (colon == std::string::npos)
        return std::nullopt;
    const auto parse = [](const std::string &part, uint64_t open)
    { return part.empty() ? std::optional<uint64_t>(open) : parse_number(part); };
    const std::optional<uint64_t> begin = parse(text.substr(0, colon), 0);
    const std::optional<uint64_t> end = parse(text.substr(colon + 1), ~uint64_t(0));
    if (!begin || !end || *begin >= *end)
        return std::nullopt;
    return std::make_pair(*begin, *end);
}

Options::Options(const std::string &json) : Options(json.empty() ? Value() : parse_json(json)) {}

Options::Options(Value object) : object_(std::move(object))
{
    if (object_.is_missing())
        object_ = Value::object();
    if (!object_.members())
        throw std::invalid_argument("the options must be a JSON object");
}

const Value *Options::find(const std::string &name)
{
    known_.insert(name);
    const Value *value = object_.find(name);
    return value && !value->is_missing() ? value : nullptr;
}

bool Options::has(const std::string &name) const
{
    const Value *value = object_.find(name);
    return value && !value->is_missing();
}

bool Options::flag(const std::string &name)
{
    const Value *value = find(name);
    if (!value)
        return false;
    if (const bool *flag = value->get_boolean())
        return *flag;
    refuse(name, "true or false");
}

std::optional<uint64_t> Options::number(const std::string &name)
{
    const Value *value = find(name);
    if (!value)
        return std::nullopt;
    if (const std::optional<uint64_t> number = number_of(*value))
        return number;
    refuse(name, "a number");
}

std::optional<std::string> Options::text(const std::string &name)
{
    const Value *value = find(name);
    if (!value)
        return std::nullopt;
    if (const std::string *text = value->get_text())
        return *text;
    refuse(name, "text");
}

// Calls `take` for the items of a list, or for the only item.
template <typename Take> void Options::for_each_item(const std::string &name, Take take)
{
    const Value *value = find(name);
    if (!value)
        return;
    if (const Value::List *items = value->items())
        std::for_each(items->begin(), items->end(), take);
    else
        take(*value);
}

std::vector<uint32_t> Options::positions(const std::string &name)
{
    std::vector<uint32_t> positions;
    for_each_item(name,
                  [&](const Value &item)
                  {
                      const std::optional<uint64_t> number = number_of(item);
                      if (!number || *number > 0xffffffff)
                          refuse(name, "a small number or a list of them");
                      positions.push_back(uint32_t(*number));
                  });
    return positions;
}

std::vector<std::string> Options::texts(const std::string &name)
{
    std::vector<std::string> texts;
    for_each_item(name,
                  [&](const Value &item)
                  {
                      if (!item.get_text())
                          refuse(name, "text or a list of texts");
                      texts.push_back(*item.get_text());
                  });
    return texts;
}

std::vector<AddressRange> Options::addresses(const std::string &name)
{
    std::vector<AddressRange> ranges;
    for_each_item(name,
                  [&](const Value &item)
                  {
                      const uint64_t *number = item.get_number();
                      const std::string *text = item.get_text();
                      const std::optional<AddressRange> range = number
                                                                    ? AddressRange{*number, *number}
                                                                : text ? parse_addresses(*text)
                                                                       : std::nullopt;
                      if (!range)
                          refuse(name, "an address, a range \"A:B\", or a list of them");
                      ranges.push_back(*range);
                  });
    return ranges;
}

std::optional<std::pair<uint64_t, uint64_t>> Options::events(const std::string &name)
{
    const std::optional<std::string> text = this->text(name);
    if (!text)
        return std::nullopt;
    const std::optional<std::pair<uint64_t, uint64_t>> range = parse_events(*text);
    if (!range)
        refuse(name, "a range \"A:B\"");
    return range;
}

void Options::finish() const
{
    for (const auto &member : *object_.members())
        if (!known_.count(member.first))
            throw std::invalid_argument("there is no option \"" + member.first + "\"");
}

void check_filter(const Store &store, const Filter &filter, Progress *progress)
{
    const auto check = [](uint32_t number, size_t count, const char *what)
    {
        if (number >= count)
            throw std::invalid_argument(std::string("there is no such ") + what);
    };
    if (filter.lane)
        check(*filter.lane, store.recording().lanes().size(), "lane");
    // Only they need the history.
    for (const uint32_t image : filter.images)
        check(image, store.history(progress).images().size(), "module");
    for (const uint32_t space : filter.spaces)
        check(space, store.history(progress).spaces().size(), "address space");
}

size_t find_register(const Store &store, const std::string &name)
{
    const std::vector<rxt::Register> &registers = store.recording().config().architecture.registers;
    std::string names;
    for (const rxt::Register &entry : registers)
    {
        if (entry.name == name)
            return size_t(&entry - registers.data());
        names += (names.empty() ? "" : ", ") + entry.name;
    }
    throw std::invalid_argument("\"" + name + "\" is not one of " +
                                (names.empty() ? "the registers, of which there are none" : names));
}
} // namespace chernobog::trace
