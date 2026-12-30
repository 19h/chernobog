#include "replay.hpp"
#include "column.hpp"
#include <algorithm>
#include <limits>

namespace chernobog::trace::rxt
{
Replay::Replay(const Chunk &chunk, const Forms &forms, const Architecture &architecture)
    : chunk_(chunk), path_(chunk.path()), cells_(architecture.cells), flags_(architecture.flags),
      layout_(architecture.flag_layout()), window_(chunk.window())
{
    plan_forms(forms, architecture);
    for (const ContextRegisters &entry : chunk.contexts())
        waiting_.emplace(entry.context, entry.registers);
    switch_to(chunk.contexts().front().context);
    next_event();
}

Replay::Speed Replay::speed_of(const Rule &rule)
{
    const bool plain =
        (rule.width == Width::w64 || rule.width == Width::w32) && rule.extend_x == Extend::none;
    switch (rule.op)
    {
    case Op::stored:
        return Speed::stored;
    case Op::memory:
        return Speed::memory;
    case Op::constant:
        return Speed::constant;
    case Op::add:
        if (plain && rule.y == immediate)
            return Speed::offset;
        if (plain && rule.extend_y == Extend::none && !rule.shift_kind)
            return Speed::sum;
        return Speed::general;
    default:
        return Speed::general;
    }
}

void Replay::plan_forms(const Forms &forms, const Architecture &architecture)
{
    const std::vector<RegisterClass> cell_classes = architecture.classes();
    std::vector<uint8_t> classes;
    size_t widest = 0;
    for (const Form *form : chunk_.local_forms(forms))
    {
        FormPlan form_plan;
        form_plan.first = uint32_t(plans_.size());
        const Rule *rule = form->rules.data();
        form->each_slot(
            [&](const Slot &slot)
            {
                Plan plan;
                plan.rule = *rule++;
                plan.speed = speed_of(plan.rule);
                uint8_t kind = 0;
                if (slot.kind == SlotKind::data)
                {
                    const AccessShape shape = form->accesses[slot.access];
                    kind = shape.write ? 2 : 1;
                    plan.part = shape.write ? Part::write : Part::read;
                    plan.unit = slot.unit;
                    plan.size = shape.unit_size(slot.unit);
                    plan.mask = ~uint64_t(0) >> (64 - 8 * plan.size);
                }
                else if (slot.kind == SlotKind::cell)
                {
                    kind = uint8_t(3 + uint8_t(cell_classes[slot.cell]));
                    plan.part = Part::cell;
                    plan.cell = slot.cell;
                }
                form_plan.data += slot.kind != SlotKind::cell;
                const bool sum = plan.speed == Speed::offset || plan.speed == Speed::sum;
                if (sum && plan.rule.width == Width::w32)
                    plan.mask &= 0xffffffff;
                classes.push_back(kind);
                plans_.push_back(plan);
            });
        form_plan.end = uint32_t(plans_.size());
        widest = std::max(widest, form->rules.size());
        forms_.push_back(form_plan);
    }
    operands_.resize(cells_ + widest);
    read_values(classes);
}

// Unpacks every column and connects it to the plan of its value.
void Replay::read_values(const std::vector<uint8_t> &classes)
{
    std::vector<uint8_t> without_rule;
    without_rule.reserve(plans_.size());
    for (const Plan &plan : plans_)
        without_rule.push_back(plan.speed == Speed::stored);
    const std::vector<Column> columns = chunk_.read_columns(without_rule);
    const Stream miss_bytes = chunk_.page_.stream(chunk_stream::failures);
    Cursor misses = miss_bytes.cursor();
    std::vector<Stream> streams;
    std::vector<Cursor> cursors;
    for (uint16_t index = 0; index < chunk_stream::value_streams; ++index)
    {
        streams.push_back(chunk_.page_.stream(uint16_t(chunk_stream::values + index)));
        cursors.push_back(streams.back().cursor());
    }
    feeds_.resize(plans_.size());
    for (const Column &column : columns)
    {
        // More values than instructions could not be used up.
        if (column.values > chunk_.instructions() ||
            values_.size() + column.values > std::numeric_limits<uint32_t>::max())
            fail_invalid("column with too many values");
        Feed &feed = feeds_[column.index];
        feed.value_at = uint32_t(values_.size());
        decode_column(column.codec, cursors[classes[column.index]].take(column.length),
                      column.values, values_);
        feed.value_end = uint32_t(values_.size());
        feed.miss_at = uint32_t(misses_.size());
        uint64_t expected = 0;
        for (uint32_t count = 0; count < column.failures; ++count)
        {
            const uint64_t distance = misses.varint();
            if (distance >= never - 1 || expected + distance >= never - 1)
                fail_invalid("position of a failure");
            misses_.push_back(uint32_t(expected + distance));
            expected += distance + 1;
        }
        feed.miss_end = uint32_t(misses_.size());
        if (column.failures)
            plans_[column.index].miss = misses_[feed.miss_at++];
    }
    misses.finish();
    for (const Cursor &cursor : cursors)
        cursor.finish();
}

void Replay::next_event()
{
    const std::vector<Event> &events = chunk_.events();
    event_position_ =
        event_ < events.size() ? events[event_].position : std::numeric_limits<size_t>::max();
}

// Continues a context with its registers, which `waiting_` holds.
void Replay::switch_to(uint64_t context)
{
    const auto found = waiting_.find(context);
    if (found == waiting_.end())
        fail_invalid("context without registers");
    if (!known_.empty())
    {
        Registers &previous = waiting_[context_];
        previous.cells.assign(operands_.begin(), operands_.begin() + ptrdiff_t(cells_));
        previous.known = known_;
    }
    context_ = context;
    std::copy(found->second.cells.begin(), found->second.cells.end(), operands_.begin());
    known_ = found->second.known;
}

// Applies the events at the current position. Transfers are effects of the
// instruction, so they wait until `transfers` is set.
void Replay::apply_events(bool transfers)
{
    while (event_position_ == position_)
    {
        const Event &event = chunk_.events()[event_];
        if (event.is_transfer() && !transfers)
            break;
        ++event_;
        next_event();
        switch (event.code)
        {
        case EventCode::context_switch:
            if (event.value != context_)
                switch_to(event.value);
            break;
        case EventCode::registers:
            event.each_register(
                [this](uint16_t cell, uint64_t value)
                {
                    operands_[cell] = value;
                    known_[cell] = 1;
                });
            break;
        case EventCode::memory:
        case EventCode::transfer_read:
        case EventCode::transfer_write:
            shadow_.write(event.value, event.bytes);
            break;
        case EventCode::memory_unknown:
        case EventCode::transfer_unknown_write:
            shadow_.forget(event.value, event.length);
            break;
        case EventCode::window:
            window_ = event.value;
            shadow_.clear();
            break;
        case EventCode::gap:
            shadow_.clear();
            break;
        default:
            break;
        }
    }
}

// Takes the next stored value of a plan. When its rule has failed, this also
// looks up the next failure.
uint64_t Replay::stored(size_t index, bool failed)
{
    Feed &feed = feeds_[index];
    if (failed)
    {
        plans_[index].miss = feed.miss_at < feed.miss_end ? misses_[feed.miss_at] : never;
        ++feed.miss_at;
    }
    if (feed.value_at == feed.value_end)
        fail_invalid("column with too few values");
    return values_[feed.value_at++];
}

bool Replay::step(Step &step)
{
    prepare();
    if (position_ == path_.size())
        return false;
    if (event_position_ == position_)
        apply_events(true);
    const uint32_t local_form = path_[position_];
    FormPlan &form = forms_[local_form];
    const uint32_t execution = form.executions++;
    uint64_t *const cells = operands_.data();
    uint64_t *const values = cells + cells_;
    const uint64_t flags = flags_ ? cells[*flags_] : 0;
    const Plan *const plans = plans_.data() + form.first;
    const size_t count = form.end - form.first;
    uint64_t address = 0;
    for (size_t index = 0; index < count; ++index)
    {
        const Plan &plan = plans[index];
        const Rule &rule = plan.rule;
        const uint64_t place = address + 8 * uint64_t(plan.unit);
        const bool failed = plan.miss == execution;
        uint64_t value;
        switch (failed ? Speed::stored : plan.speed)
        {
        case Speed::memory:
            if (shadow_.load(place, plan.size, value))
            {
                values[index] = value;
                continue;
            }
            [[fallthrough]];
        case Speed::stored:
            value = stored(form.first + index, failed);
            break;
        case Speed::constant:
            value = rule.constant & plan.mask;
            break;
        case Speed::offset:
            value = (cells[rule.x] + rule.constant) & plan.mask;
            break;
        case Speed::sum:
            value =
                (cells[rule.x] + (cells[rule.y] << rule.shift_amount) + rule.constant) & plan.mask;
            break;
        default:
            value = evaluate(rule, cells, plan.part == Part::cell ? cells[plan.cell] : 0, flags,
                             layout_) &
                    plan.mask;
            break;
        }
        values[index] = value;
        if (plan.part == Part::address)
            address = value;
        else if (plan.part != Part::cell)
            shadow_.store(place, plan.size, value);
    }
    for (size_t index = form.data; index < count; ++index)
    {
        cells[plans[index].cell] = values[index];
        known_[plans[index].cell] = 1;
    }
    step.position = uint32_t(position_++);
    step.local_form = local_form;
    step.values = values;
    step.count = count;
    return true;
}

void Replay::run_to(uint32_t position)
{
    Step ignored;
    while (position_ < position)
        if (!step(ignored))
            fail_invalid("position after the end of a chunk");
    prepare();
}

void Replay::finish()
{
    prepare();
    if (position_ != path_.size())
        fail_invalid("replay stopped early");
    if (event_ != chunk_.events().size())
        fail_invalid("transfer without an instruction");
    for (size_t index = 0; index < plans_.size(); ++index)
        if (feeds_[index].value_at != feeds_[index].value_end || plans_[index].miss != never)
            fail_invalid("column with too many values");
}
} // namespace chernobog::trace::rxt
