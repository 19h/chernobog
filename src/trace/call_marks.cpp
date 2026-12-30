#include "call_marks.hpp"
#include "query.hpp"
#include "rxt/replay.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
using rxt::Flow;

// Those after which it takes a look where execution went on.
constexpr FlowSet ends{Flow::unknown,       Flow::indirect_jump, Flow::call,
                       Flow::indirect_call, Flow::ret,           Flow::system};

std::optional<size_t> find_stack_cell(const rxt::Architecture &architecture)
{
    const char *name = nullptr;
    switch (architecture.isa)
    {
    case rxt::Isa::x86_64:
        name = "rsp";
        break;
    case rxt::Isa::aarch64:
        name = "sp";
        break;
    case rxt::Isa::aarch32:
        name = "r13";
        break;
    case rxt::Isa::riscv64:
        name = "x2";
        break;
    default:
        return std::nullopt;
    }
    for (const rxt::Register &entry : architecture.registers)
        if (entry.name == name)
            return entry.cell;
    return std::nullopt;
}

// Bytes of arguments that a return of x86 removes.
uint16_t find_popped(const rxt::Form &form)
{
    const auto is_prefix = [](uint8_t byte)
    {
        return byte == 0x66 || byte == 0x67 || byte == 0xf2 || byte == 0xf3 || byte == 0x2e ||
               byte == 0x36 || byte == 0x3e || byte == 0x26 || byte == 0x64 || byte == 0x65;
    };
    size_t at = 0;
    while (at < form.bytes.size() && is_prefix(form.bytes[at]))
        ++at;
    if (form.mode == 64 && at < form.bytes.size() && (form.bytes[at] & 0xf0) == 0x40)
        ++at;
    if (at + 3 > form.bytes.size() || (form.bytes[at] != 0xc2 && form.bytes[at] != 0xca))
        return 0;
    return uint16_t(load_little(form.bytes.data() + at + 1, 2));
}

bool is_user(rxt::Isa isa, const std::optional<uint64_t> &privilege)
{
    switch (isa)
    {
    case rxt::Isa::x86_64:
        return privilege == 3;
    case rxt::Isa::aarch32:
        return privilege == 0x10;
    case rxt::Isa::aarch64:
    case rxt::Isa::riscv64:
        return privilege == 0;
    default:
        return false;
    }
}

// The positions of a chunk that get marks.
std::vector<uint32_t> find_positions(const Section &section, const rxt::Forms &forms)
{
    const std::vector<uint32_t> &local = section.chunk.forms();
    std::vector<uint8_t> is_end(local.size());
    for (size_t form = 0; form < local.size(); ++form)
        is_end[form] = ends.contains(forms[local[form]].flow);

    std::vector<uint32_t> positions;
    const auto add = [&](uint32_t position)
    {
        if (positions.empty() || positions.back() < position)
            positions.push_back(position);
    };
    const std::vector<rxt::Event> &events = section.chunk.events();
    size_t event = 0;
    for (const Span &span : section.spans)
    {
        add(span.begin);
        uint32_t position = span.begin;
        while (position < span.end)
        {
            while (event < events.size() &&
                   (events[event].position < position || !concerns_calls(events[event])))
                ++event;
            const uint32_t stop =
                event < events.size() ? std::min(events[event].position, span.end) : span.end;
            for (; position < stop; ++position)
                if (is_end[section.path[position]])
                {
                    add(position);
                    if (position + 1 < span.end)
                        add(position + 1);
                }
            if (position == span.end)
                break;
            // An event at a position comes before the instruction there.
            if (position > span.begin)
                add(position - 1);
            add(position);
            while (event < events.size() && events[event].position == position)
                ++event;
        }
        add(span.end - 1);
    }
    return positions;
}
} // namespace

bool concerns_calls(const rxt::Event &event)
{
    switch (uint16_t(event.code))
    {
    case rxt::system_code::exception:
    case rxt::system_code::resumed:
    case rxt::system_code::thread:
    case rxt::system_code::process_ended:
    case rxt::system_code::cpu:
        return true;
    default:
        return event.code == rxt::EventCode::gap || event.code == rxt::EventCode::window;
    }
}

CallScanner::CallScanner(const Store &store, Progress *progress)
    : store_(store), history_(store.history(progress)),
      isa_(store.recording().config().architecture.isa),
      is_machine_(store.recording().config().has(rxt::Capability::domains)),
      pushes_address_(isa_ == rxt::Isa::x86_64)
{
    const rxt::Config &config = store.recording().config();
    if (!config.has(rxt::Capability::transitions))
        throw UnavailableError("the recording does not tell which instructions follow each other");
    if (config.has(rxt::Capability::registers))
        stack_ = find_stack_cell(config.architecture);
}

CallMarks CallScanner::scan(size_t segment) const
{
    CallMarks result;
    result.section = store_.section(segment, false);
    const Section &section = *result.section;
    const rxt::Forms &forms = store_.lane(store_.segments()[segment].lane).forms;
    const std::vector<uint32_t> positions = find_positions(section, forms);
    const std::vector<Stay> stays = history_.stays(segment, section.chunk);
    const std::vector<rxt::Event> &events = section.chunk.events();

    result.marks.reserve(positions.size());
    size_t stay = 0, event = 0;
    for (const uint32_t position : positions)
    {
        CallMark &mark = result.marks.emplace_back();
        const rxt::Form &form = forms[section.chunk.forms()[section.path[position]]];
        mark.position = position;
        mark.address = form.address;
        mark.flow = form.flow;
        mark.size = uint8_t(form.bytes.size());
        if (form.flow == Flow::ret && pushes_address_)
            mark.popped = find_popped(form);
        while (stays[stay].end <= position)
            ++stay;
        mark.space = stays[stay].setting.space;
        mark.is_user = is_user(isa_, stays[stay].setting.privilege);
        while (event < events.size() && events[event].position < position)
            ++event;
        for (; event < events.size() && events[event].position == position; ++event)
            if (events[event].code == rxt::EventCode::outcome)
            {
                mark.is_emulated = rxt::Outcome(events[event].value) == rxt::Outcome::emulated;
                mark.is_completed = mark.is_emulated;
            }
    }

    if (!stack_)
        return result;
    rxt::Replay replay(section.chunk, forms, store_.recording().config().architecture);
    rxt::Replay::Step step;
    uint32_t position = 0;
    for (CallMark &mark : result.marks)
    {
        for (; position < mark.position; ++position)
            replay.step(step);
        replay.prepare();
        mark.before = replay.cell(*stack_);
        replay.step(step);
        ++position;
        mark.after = replay.cell(*stack_);
    }
    return result;
}
} // namespace chernobog::trace
