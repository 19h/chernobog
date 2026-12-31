#include "report_parts.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
std::string describe_access_rights(uint8_t rights)
{
    std::string text = "---";
    if (rights & rxt::access::read)
        text[0] = 'r';
    if (rights & rxt::access::write)
        text[1] = 'w';
    if (rights & rxt::access::execute)
        text[2] = 'x';
    return text;
}

Value describe_name(const std::string &name) { return name.empty() ? Value() : Value::text(name); }

Value describe_address(const std::optional<uint64_t> &address)
{
    return address ? Value::address(*address) : Value();
}

Value describe_mode(rxt::Isa isa, uint8_t mode)
{
    const auto choose = [mode](std::initializer_list<const char *> names)
    {
        const char *name = mode < names.size() ? names.begin()[mode] : nullptr;
        return name ? Value::text(name) : Value();
    };
    switch (isa)
    {
    case rxt::Isa::x86_64:
        return mode == rxt::unknown_mode ? Value() : Value::text(std::to_string(mode));
    case rxt::Isa::aarch64:
        return choose({"a64", nullptr, nullptr, nullptr, "a32", "thumb"});
    case rxt::Isa::aarch32:
        return choose({"a32", "thumb", "jazelle"});
    default:
        return Value();
    }
}

const char *name_of(rxt::Cause cause)
{
    constexpr const char *names[] = {nullptr, "instruction", "interrupt", "signal", "call"};
    return names[size_t(cause)];
}

void set_range(Value &row, uint64_t address, uint64_t length)
{
    row.set("address", Value::address(address));
    row.set("size", Value::address(length));
}

void set_rights(Value &row, uint8_t rights)
{
    row.set("access", Value::text(describe_access_rights(rights)));
    row.set("shared", Value::boolean(rights & rxt::access::shared));
}

// The number that these bytes are, the least significant one first.
Value describe_bytes(const std::vector<uint8_t> &bytes)
{
    if (bytes.size() <= 8)
        return Value::address(load_little(bytes.data(), bytes.size()));
    return Value::text(wide_number({bytes.begin(), bytes.end()}));
}

// The registers that an event changed outside the recorded instructions.
Value describe_registers(const rxt::Architecture &architecture, const rxt::Event &event)
{
    std::vector<std::optional<uint64_t>> cells(architecture.cells);
    event.each_register([&](uint16_t cell, uint64_t value) { cells[cell] = value; });
    Value registers = Value::object();
    for (size_t number = 0; number < architecture.registers.size(); ++number)
    {
        const rxt::Register &entry = architecture.registers[number];
        const auto first = cells.begin() + entry.cell, last = first + entry.cells();
        if (std::any_of(first, last, [](const auto &cell) { return cell.has_value(); }))
            registers.set(entry.name, describe_register(entry, {first, last}));
    }
    return registers;
}

// Adds what is known about an event of the system.
struct SystemWriter
{
    const Store &store;
    const History &history;
    uint32_t lane;
    Value &row;

    void operator()(const rxt::ProcessEvent &event) const
    {
        row.set("process", Value::number(event.process));
        row.set("space", describe_number(history.find_space(lane, event)));
    }
    void operator()(const rxt::TranslationEvent &event) const
    {
        row.set("space", describe_number(history.find_space(lane, event)));
        row.set("translation", Value::boolean(event.tables.has_value()));
        row.set("root", event.tables ? Value::address(event.tables->root) : Value());
    }
    void operator()(const rxt::PrivilegeEvent &event) const
    {
        row.set("privilege", Value::number(event.level));
    }
    void operator()(const rxt::Module &event) const { set_module(event.number); }
    void operator()(const rxt::UnloadEvent &event) const { set_module(event.module); }
    void operator()(const rxt::MapEvent &event) const { set_mapping(row, event, event.access); }
    void operator()(const rxt::UnmapEvent &event) const
    {
        set_range(row, event.address, event.length);
    }
    void operator()(const rxt::ProtectEvent &event) const
    {
        set_range(row, event.address, event.length);
        set_rights(row, event.access);
    }
    void operator()(const rxt::CallEvent &event) const
    {
        row.set("context", describe_context(event.context));
        row.set("number", describe_number(event.number));
        row.set("name", describe_name(event.name));
        Value arguments = Value::list();
        for (const uint64_t argument : event.arguments)
            arguments.push(Value::address(argument));
        row.set("arguments", std::move(arguments));
    }
    void operator()(const rxt::ReturnEvent &event) const
    {
        row.set("context", describe_context(event.context));
        row.set("number", describe_number(event.number));
        row.set("value", Value::address(event.value));
        row.set("failed", Value::boolean(event.has_failed));
    }
    void operator()(const rxt::ExceptionEvent &event) const
    {
        const char *cause = name_of(event.cause);
        row.set("context", describe_context(event.context));
        row.set("cause", cause ? Value::text(cause) : Value());
        row.set("number", Value::number(event.number));
        row.set("name", describe_name(event.name));
        row.set("detail", Value::address(event.detail));
        row.set("address", describe_address(event.address));
        row.set("source", Value::address(event.source));
    }
    void operator()(const rxt::ResumeEvent &event) const
    {
        row.set("context", describe_context(event.context));
    }
    void operator()(const rxt::ThreadEvent &event) const
    {
        row.set("context", describe_context(event.context));
        if (event.ending)
            set_ending(row, event.ending);
    }
    void operator()(const rxt::ProcessEndEvent &event) const
    {
        row.set("process", Value::number(event.process));
        set_ending(row, event.ending);
    }
    void operator()(const rxt::CpuEvent &event) const
    {
        row.set("context", describe_context(event.context));
    }
    void operator()(const rxt::PageEvent &event) const
    {
        constexpr const char *tables[] = {"root", "upper", "all"};
        row.set("address", Value::address(event.number << rxt::page_bits));
        row.set("tables", Value::text(tables[size_t(event.reach)]));
        row.set("physical_address",
                event.place ? Value::address(event.place->frame << rxt::page_bits) : Value());
        row.set("device", event.place ? Value::boolean(event.place->is_device) : Value());
    }
    void operator()(const rxt::StoreEvent &event) const
    {
        row.set("physical_address", Value::address(event.address));
        row.set("size", Value::address(event.length));
        row.set("known", Value::boolean(event.bytes.size != 0));
    }
    void operator()(const rxt::ContentsEvent &event) const
    {
        const bool is_physical = store.recording().config().has(rxt::Capability::translations);
        row.set(is_physical ? "physical_address" : "address", Value::address(event.address));
        row.set("size", Value::address(event.length));
    }
    void operator()(const rxt::SystemRegistersEvent &event) const
    {
        Value registers = Value::object();
        for (const rxt::SystemRegister &entry : event.registers)
            registers.set(entry.name, describe_bytes(entry.bytes));
        row.set("context", describe_context(event.context));
        row.set("registers", std::move(registers));
    }

    void set_module(uint64_t number) const
    {
        const std::optional<uint32_t> image = history.find_module(lane, number);
        const LoadedImage *loaded = image ? &history.images()[*image] : nullptr;
        row.set("module", describe_number(image));
        row.set("base", loaded ? Value::address(loaded->module.base) : Value());
        row.set("path", loaded ? describe_name(loaded->module.path) : Value());
    }
};
} // namespace

Value describe_context(uint64_t context)
{
    return context == rxt::unknown_context ? Value() : Value::number(context);
}

Value describe_process(const History &history, const std::optional<uint32_t> &space)
{
    const AddressSpace::OfProcess *owner = space ? history.spaces()[*space].process() : nullptr;
    return owner ? Value::number(owner->process) : Value();
}

void set_address(Value &row, const History &history, uint64_t address,
                 const std::optional<uint32_t> &image)
{
    row.set("address", Value::address(address));
    row.set("module", describe_number(image));
    row.set("offset",
            image ? Value::address(address - history.images()[*image].module.base) : Value());
}

void set_code(Value &row, rxt::Isa isa, const rxt::Form &form)
{
    row.set("mode", describe_mode(isa, form.mode));
    row.set("bytes",
            form.bytes.empty() ? Value() : Value::bytes({form.bytes.data(), form.bytes.size()}));
}

std::string wide_number(const std::vector<std::optional<uint8_t>> &bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text = "0x";
    for (size_t at = bytes.size(); at-- > 0;)
    {
        const std::optional<uint8_t> byte = bytes[at];
        text += byte ? digits[*byte >> 4] : '?';
        text += byte ? digits[*byte & 15] : '?';
    }
    return text;
}

void set_mapping(Value &row, const rxt::MapEvent &mapping, uint8_t rights)
{
    set_range(row, mapping.address, mapping.length);
    set_rights(row, rights);
    row.set("offset", describe_address(mapping.offset));
    row.set("name", describe_name(mapping.name));
}

Value describe_mapped(const Store &store, uint32_t lane, const MappedMemory &memory)
{
    Value mapped = Value::object();
    set_mapping(mapped, *memory.source, memory.access);
    mapped.set("from", describe_number(store.event_of(lane, memory.begin)));
    mapped.set("until", memory.end ? describe_number(store.event_of(lane, *memory.end)) : Value());
    return mapped;
}

Value describe_register(const rxt::Register &entry, const Cells &cells)
{
    if (entry.bits <= 64 && cells.front())
        return Value::address(*cells.front());
    std::vector<std::optional<uint8_t>> bytes;
    for (const std::optional<uint64_t> &cell : cells)
        for (unsigned byte = 0; byte < 8 && bytes.size() < (entry.bits + 7u) / 8; ++byte)
            bytes.push_back(cell ? std::optional<uint8_t>(uint8_t(*cell >> (8 * byte)))
                                 : std::nullopt);
    return Value::text(wide_number(bytes));
}

void set_ending(Value &row, const std::optional<rxt::Ending> &ending)
{
    row.set("end", ending ? Value::text(ending->is_killed ? "killed" : "exited") : Value());
    row.set("status", ending ? Value::number(ending->status) : Value());
}

namespace
{
Value describe_happening(const Store &store, uint32_t lane, const Happening &happening)
{
    const rxt::Event &event = *happening.event;
    Value row = Value::object();
    row.set("kind", Value::text(name_of(happening.kind)));
    switch (happening.kind)
    {
    case Kind::gap:
        row.set("instructions", event.counted ? Value::number(event.value) : Value());
        return row;
    case Kind::window:
        row.set("window", Value::number(event.value));
        return row;
    case Kind::context_switch:
        row.set("context", describe_context(event.value));
        return row;
    case Kind::registers:
        row.set("registers", describe_registers(store.recording().config().architecture, event));
        return row;
    case Kind::memory:
        // The contents can be large.
        set_range(row, event.value, event.bytes.size ? event.bytes.size : event.length);
        row.set("known", Value::boolean(event.code == rxt::EventCode::memory));
        return row;
    default:
        break;
    }
    if (const std::optional<rxt::SystemEvent> decoded = rxt::decode_system_event(event))
        std::visit(SystemWriter{store, store.history(), lane, row}, *decoded);
    return row;
}

rxt::ContentsEvent read_contents(const Happening &happening)
{
    return std::get<rxt::ContentsEvent>(*rxt::decode_system_event(*happening.event));
}
} // namespace

Value describe_happenings(const Store &store, uint32_t lane,
                          const std::vector<Happening> &happenings)
{
    Value list = Value::list();
    for (size_t at = 0; at < happenings.size(); ++at)
    {
        const Happening &happening = happenings[at];
        if (happening.kind != Kind::contents)
        {
            list.push(describe_happening(store, lane, happening));
            continue;
        }
        // A checkpoint can have thousands of them. Mostly their memory adjoins.
        rxt::ContentsEvent all = read_contents(happening);
        for (; at + 1 < happenings.size() && happenings[at + 1].kind == Kind::contents; ++at)
        {
            const rxt::ContentsEvent next = read_contents(happenings[at + 1]);
            if (next.address != all.address + all.length)
                break;
            all.length += next.length;
        }
        Value row = Value::object();
        row.set("kind", Value::text(name_of(happening.kind)));
        SystemWriter{store, store.history(), lane, row}(all);
        list.push(std::move(row));
    }
    return list;
}
} // namespace chernobog::trace
