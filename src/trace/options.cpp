#include "options.hpp"
#include "json.hpp"
#include "register_part.hpp"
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

struct FlowType
{
    const char *name;
    FlowSet flows;
};
constexpr FlowType flow_types[] = {
    {"call", {rxt::Flow::call, rxt::Flow::indirect_call}},
    {"indirect-call", {rxt::Flow::indirect_call}},
    {"jump", {rxt::Flow::jump, rxt::Flow::indirect_jump}},
    {"indirect-jump", {rxt::Flow::indirect_jump}},
    {"conditional-jump", {rxt::Flow::conditional_jump}},
    {"return", {rxt::Flow::ret}},
    {"system", {rxt::Flow::system}},
};

[[noreturn]] void refuse_name(const std::string &name, const std::vector<std::string> &names)
{
    std::string list;
    for (const std::string &entry : names)
        list += (list.empty() ? "" : ", ") + entry;
    throw std::invalid_argument("\"" + name + "\" is not one of " + list);
}

void add_type(const std::string &name, Filter &filter)
{
    for (const FlowType &type : flow_types)
        if (name == type.name)
        {
            filter.flows = filter.flows | type.flows;
            return;
        }
    for (size_t kind = 0; kind < kind_count; ++kind)
        if (name == name_of(Kind(kind)))
        {
            filter.kinds.insert(Kind(kind));
            return;
        }
    refuse_name(name, event_types());
}

// Adds the registers that have the one with this name.
void add_register(const Store &store, const std::string &name, Filter &filter)
{
    const rxt::Architecture &architecture = store.recording().config().architecture;
    const RegisterPart part = find_register(architecture, name);
    for (size_t number = 0; number < architecture.registers.size(); ++number)
    {
        const rxt::Register &entry = architecture.registers[number];
        if (entry.cell < part.end_cell() && part.cell < entry.cell + entry.cells())
            filter.registers.push_back(number);
    }
}

// The address spaces of a process. It gets another one for each program that it
// runs, and a lane that was forked has its own.
std::vector<uint32_t> find_process(const Store &store, uint64_t process, Progress *progress)
{
    std::vector<uint32_t> spaces;
    bool has_processes = tells_all(store.recording().config(), Kind::process);
    const std::vector<AddressSpace> &all = store.history(progress).spaces();
    for (size_t number = 0; number < all.size(); ++number)
    {
        const AddressSpace::OfProcess *owner = all[number].process();
        has_processes |= owner != nullptr;
        if (owner && owner->process == process)
            spaces.push_back(uint32_t(number));
    }
    if (!has_processes)
        throw UnavailableError("the recording does not tell which processes ran");
    if (spaces.empty())
        throw std::invalid_argument("there is no process " + std::to_string(process));
    return spaces;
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

bool Options::is_empty() const
{
    const auto &members = *object_.members();
    return std::all_of(members.begin(), members.end(),
                       [](const auto &member) { return member.second.is_missing(); });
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

std::vector<uint64_t> Options::numbers(const std::string &name)
{
    std::vector<uint64_t> numbers;
    for_each_item(name,
                  [&](const Value &item)
                  {
                      const std::optional<uint64_t> number = number_of(item);
                      if (!number)
                          refuse(name, "a number or a list of them");
                      numbers.push_back(*number);
                  });
    return numbers;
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

std::vector<Value> Options::items(const std::string &name)
{
    std::vector<Value> items;
    for_each_item(name, [&](const Value &item) { items.push_back(item); });
    return items;
}

std::optional<Options> Options::object(const std::string &name)
{
    const Value *value = find(name);
    if (!value)
        return std::nullopt;
    if (!value->members())
        refuse(name, "an object");
    return Options(*value);
}

std::vector<Options> Options::objects(const std::string &name)
{
    std::vector<Options> objects;
    for_each_item(name,
                  [&](const Value &item)
                  {
                      if (!item.members())
                          refuse(name, "a list of objects");
                      objects.emplace_back(item);
                  });
    return objects;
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

void check_modules(const Store &store, Progress *progress)
{
    if (!store.recording().config().has(rxt::Capability::modules) &&
        store.history(progress).images().empty())
        throw UnavailableError("the recording does not tell which modules were loaded");
}

void check_spaces(const Store &store, Progress *progress)
{
    const rxt::Config &config = store.recording().config();
    if (!config.has(rxt::Capability::domains) && !config.has(rxt::Capability::lifecycle) &&
        store.history(progress).spaces().empty())
        throw UnavailableError("the recording does not tell which address spaces were used");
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
    if (!filter.images.empty())
        check_modules(store, progress);
    for (const uint32_t image : filter.images)
        check(image, store.history(progress).images().size(), "module");
    if (!filter.spaces.empty())
        check_spaces(store, progress);
    for (const uint32_t space : filter.spaces)
        check(space, store.history(progress).spaces().size(), "address space");
}

void check_event(const Store &store, uint64_t event)
{
    if (event >= store.events())
        throw std::invalid_argument("there is no event " + std::to_string(event));
}

std::vector<std::string> event_types()
{
    std::vector<std::string> names;
    for (const FlowType &type : flow_types)
        names.push_back(type.name);
    for (size_t kind = 0; kind < kind_count; ++kind)
        names.push_back(name_of(Kind(kind)));
    return names;
}

void complete_filter(const Store &store, const FilterNames &names, Filter &filter,
                     Progress *progress)
{
    check_filter(store, filter, progress);
    for (const std::string &name : names.registers)
        add_register(store, name, filter);
    for (const std::string &name : names.types)
        add_type(name, filter);
    if (names.processes.empty())
        return;
    std::vector<uint32_t> spaces;
    for (const uint64_t process : names.processes)
        for (const uint32_t space : find_process(store, process, progress))
            if (filter.spaces.empty() ||
                std::find(filter.spaces.begin(), filter.spaces.end(), space) != filter.spaces.end())
                spaces.push_back(space);
    // An empty list would stand for all of them.
    if (spaces.empty())
        throw std::invalid_argument("the process never had one of these address spaces");
    filter.spaces = std::move(spaces);
}
} // namespace chernobog::trace
