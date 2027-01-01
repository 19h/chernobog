#include "recorded_calls.hpp"
#include "section_addresses.hpp"
#include "trace/accesses.hpp"
#include "trace/calls.hpp"
#include "trace/invocations.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
std::unordered_map<uint64_t, InstructionCalls> list_instructions(const Code &code)
{
    std::unordered_map<uint64_t, InstructionCalls> result;
    const auto add = [&](uint64_t address, const Call &call)
    {
        InstructionCalls &calls = result[address];
        ++calls.count;
        calls.has_function |= call.kind == Call::Kind::function;
        calls.changes_memory |= call.writes_memory;
    };
    std::vector<std::vector<uint32_t>> before(code.blocks.size());
    for (uint32_t number = 0; number < code.blocks.size(); ++number)
        for (const Block::Target &target : code.blocks[number].targets)
            before[target.block].push_back(number);
    for (uint32_t number = 0; number < code.blocks.size(); ++number)
    {
        const Block &block = code.blocks[number];
        size_t mark = 0;
        for (const Mark &each : block.marks)
            result.emplace(each.address, InstructionCalls());
        for (uint32_t step = 0; step < block.steps.size(); ++step)
        {
            while (mark < block.marks.size() && block.marks[mark].first <= step)
                ++mark;
            if (block.steps[step].op != Op::call)
                continue;
            const Call &call = code.calls[size_t(block.steps[step].value)];
            if (mark != 0)
            {
                add(block.marks[mark - 1].address, call);
                continue;
            }
            // The steps in front of the first mark belong to the instructions that lead here.
            std::vector<uint32_t> open(before[number]);
            std::vector<bool> seen(code.blocks.size());
            while (!open.empty())
            {
                const uint32_t at = open.back();
                open.pop_back();
                if (seen[at])
                    continue;
                seen[at] = true;
                if (code.blocks[at].marks.empty())
                    open.insert(open.end(), before[at].begin(), before[at].end());
                else
                    add(code.blocks[at].marks.back().address, call);
            }
        }
    }
    return result;
}

namespace
{
void add_changes(const Cells &before, const Cells &after, std::vector<RecordedRun::Change> &changes)
{
    for (uint32_t cell = 0; cell < after.size(); ++cell)
        if (before[cell] != after[cell])
            changes.push_back({cell, after[cell]});
}
} // namespace

const char *name_of(RecordedRun::End end)
{
    switch (end)
    {
    case RecordedRun::End::left:
        return "left";
    case RecordedRun::End::unseen:
        return "it goes on in code that was not recorded";
    case RecordedRun::End::called:
        return "a call did not come back";
    case RecordedRun::End::interrupted:
        return "interrupted";
    case RecordedRun::End::disturbed:
        return "others changed its memory";
    case RecordedRun::End::cut:
        return "cut";
    }
    return "";
}

// Goes from one instruction of a function to the next one.
class RecordedCalls::Reader
{
  public:
    Reader(const RecordedCalls &calls, const Function &function)
        : store_(calls.store_), mapping_(calls.mapping_), all_(calls.store_.invocations()),
          function_(function),
          links_(find_register_links(store_.recording().config().architecture, *function.code))
    {
    }

    RecordedRun read(uint64_t event, size_t most_instructions)
    {
        uint64_t number = all_.at(event);
        bool has_gap = false;
        for (;;)
        {
            go_to(event);
            const Cells now = read_cells();
            if (run_.instructions.empty())
                run_.start = now;
            else
                finish_last(now);
            const uint64_t recorded = form().address;
            const std::optional<uint64_t> address = find_address(recorded);
            const auto known =
                address ? function_.instructions.find(*address) : function_.instructions.end();
            if (known == function_.instructions.end())
                return end(RecordedRun::End::left, recorded);
            if (run_.instructions.empty())
                run_.distance = recorded - *address;
            if (run_.instructions.size() >= most_instructions)
                return end(RecordedRun::End::cut);
            before_ = now;
            const trace::rxt::Flow flow = form().flow;
            if (const std::optional<RecordedRun::End> problem = read_instruction(event, *address))
                return end(*problem);

            if (known->second.changes_memory)
                memory_.clear();
            // After a gap, nobody knows which function called this one.
            const bool returns = has_gap && flow == trace::rxt::Flow::ret && find_stack(now) &&
                                 find_stack(now) == find_stack(run_.start);
            // Most instructions are followed by another one of the same function.
            if (!returns && event + 1 < stays_until(event))
            {
                ++event;
                continue;
            }
            if (const std::optional<uint64_t> callee = all_.begun_by(event))
            {
                const trace::Invocation called = all_.get(*callee);
                if (known->second.count == 0)
                {
                    // A call that only stores an address goes on in the function.
                    if (!called.first)
                        return end(RecordedRun::End::interrupted);
                    event = *called.first;
                    continue;
                }
                run_.instructions.back().called = called.target;
                std::optional<uint64_t> back;
                if (called.end == trace::Invocation::End::returned && called.is_certain())
                    back = all_.came_back_at(called);
                else if (called.end == trace::Invocation::End::left_out)
                {
                    back = find_way_back(event, called);
                    has_gap = true;
                    number = back ? all_.at(*back) : 0;
                }
                if (!back)
                    return end(RecordedRun::End::called);
                event = *back;
                continue;
            }
            const auto next = trace::find_continuation(store_, store_.execution(event));
            if (returns || all_.ended_by(event) == number)
                return end(RecordedRun::End::left,
                           next ? std::optional(next->address) : std::nullopt);
            if (!next && (flow == trace::rxt::Flow::ret || flow == trace::rxt::Flow::jump ||
                          flow == trace::rxt::Flow::indirect_jump))
                return end(RecordedRun::End::unseen);
            if (!next || !next->event)
                return end(RecordedRun::End::interrupted);
            event = *next->event;
        }
    }

  private:
    std::optional<uint64_t> find_stack(const Cells &cells) const
    {
        for (const RegisterLink &link : links_.list)
            if (link.place.offset == function_.code->stack_pointer)
                if (const MaybeNumber value = read_register(link, cells))
                    return value->low();
        return std::nullopt;
    }
    // Where a call came back when some of what it did was not recorded: at its address with the
    // same stack pointer, without another call from the same place before that.
    std::optional<uint64_t> find_way_back(uint64_t event, const trace::Invocation &called)
    {
        if (!called.return_address || !called.site || !called.stack)
            return std::nullopt;
        trace::Filter filter;
        filter.lane = called.lane;
        filter.context = called.context;
        filter.addresses = {{*called.site, *called.site},
                            {*called.return_address, *called.return_address}};
        const auto back = trace::Query(store_, filter).next(event + 1);
        if (!back)
            return std::nullopt;
        go_to(*back);
        return form().address == *called.return_address && find_stack(read_cells()) == called.stack
                   ? back
                   : std::nullopt;
    }

    // A chunk of the recording.
    struct Part
    {
        Part(const trace::Store &store, size_t number)
            : segment(number), place(store.segments()[number]), section(store.section(number)),
              forms(store.lane(place.lane).forms),
              stays(store.history().stays(number, section->chunk)),
              lane_event(store.instruction_of(place.first)),
              replay(section->chunk, forms, store.recording().config().architecture)
        {
        }

        size_t segment;
        const trace::Store::Segment &place;
        std::shared_ptr<const trace::Section> section;
        const trace::rxt::Forms &forms;
        std::vector<trace::Stay> stays;
        uint64_t lane_event;
        trace::rxt::Replay replay;
        // The first event of the chunk that is not before the next instruction.
        size_t event = 0;
    };

    void go_to(uint64_t event)
    {
        const size_t segment = store_.segment_of(event);
        const uint32_t position = uint32_t(event - store_.segments()[segment].first);
        if (!part_ || part_->segment != segment || part_->replay.position() > position)
            part_ = std::make_unique<Part>(store_, segment);
        part_->replay.run_to(position);
        part_->replay.prepare();
    }
    const trace::rxt::Form &form() const
    {
        return part_
            ->forms[part_->section->chunk.forms()[part_->section->path[part_->replay.position()]]];
    }
    std::optional<uint64_t> find_address(uint64_t recorded) const
    {
        const uint32_t position = part_->replay.position();
        const auto stay =
            std::partition_point(part_->stays.begin(), part_->stays.end(),
                                 [&](const trace::Stay &each) { return each.end <= position; });
        return mapping_.find_address(
            part_->place.lane, part_->lane_event + position,
            stay == part_->stays.end() ? std::nullopt : stay->setting.space, recorded);
    }
    Cells read_cells() const
    {
        Cells cells(store_.recording().config().architecture.cells);
        for (size_t at = 0; at < cells.size(); ++at)
            cells[at] = part_->replay.cell(at);
        return cells;
    }
    // Until which event the context stays in the function, or in another one that it calls.
    uint64_t stays_until(uint64_t event)
    {
        if (event >= stretch_end_ || event < stretch_begin_)
        {
            stretch_begin_ = event;
            stretch_end_ = std::max(all_.stretch(event).end, event + 1);
        }
        return stretch_end_;
    }

    // What the last instruction left behind, as the next one finds it.
    void finish_last(const Cells &now)
    {
        RecordedRun::Instruction &last = run_.instructions.back();
        run_.changes.resize(run_.instructions.size() == 1
                                ? 0
                                : run_.instructions[run_.instructions.size() - 2].changes);
        add_changes(before_, now, run_.changes);
        last.changes = run_.changes.size();
    }

    std::optional<RecordedRun::End> read_instruction(uint64_t event, uint64_t address)
    {
        const std::vector<trace::rxt::Event> &events = part_->section->chunk.events();
        const uint32_t position = part_->replay.position();
        size_t &at = part_->event;
        while (at < events.size() && events[at].position < position)
            ++at;
        // After a system call, the function goes on.
        for (size_t each = at; each < events.size() && events[each].position == position; ++each)
            if (events[each].code == trace::rxt::EventCode::outcome &&
                trace::rxt::Outcome(events[each].value) != trace::rxt::Outcome::emulated)
                return RecordedRun::End::interrupted;
        const size_t first = run_.accesses.size();
        const auto add = [&](bool is_write, uint64_t place, uint64_t size, const uint8_t *bytes)
        {
            RecordedRun::Access access{is_write, place, uint32_t(size), std::nullopt};
            if (bytes)
            {
                access.bytes = run_.bytes.size();
                run_.bytes.insert(run_.bytes.end(), bytes, bytes + size);
            }
            run_.accesses.push_back(access);
        };
        const trace::rxt::Form &now = form();
        if (at < events.size() && events[at].position == position)
            at = trace::visit_transfers(events, at, part_->replay, add);
        trace::rxt::Replay::Step step;
        part_->replay.step(step);
        trace::visit_accesses(now, step.values, add);
        if (!follow_memory(first))
        {
            run_.accesses.resize(first);
            return RecordedRun::End::disturbed;
        }
        run_.instructions.push_back(
            {event, address, std::nullopt, run_.accesses.size(), run_.changes.size()});
        finish_last(read_cells());
        return std::nullopt;
    }

    // Whether the instruction reads what the function itself has found or written there before.
    bool follow_memory(size_t first)
    {
        for (const bool is_write : {false, true})
            for (size_t at = first; at < run_.accesses.size(); ++at)
            {
                const RecordedRun::Access &access = run_.accesses[at];
                if (access.is_write != is_write)
                    continue;
                for (uint64_t byte = 0; byte < access.size; ++byte)
                {
                    const uint64_t place = access.address + byte;
                    if (!access.bytes)
                    {
                        if (is_write)
                            memory_.erase(place);
                        continue;
                    }
                    const uint8_t value = run_.bytes[*access.bytes + byte];
                    if (is_write)
                        memory_[place] = value;
                    else if (memory_.emplace(place, value).first->second != value)
                        return false;
                }
            }
        return true;
    }

    RecordedRun end(RecordedRun::End why, std::optional<uint64_t> next = std::nullopt)
    {
        run_.end = why;
        run_.next = next;
        return std::move(run_);
    }

    const trace::Store &store_;
    const trace::Mapping &mapping_;
    const trace::Invocations &all_;
    const Function &function_;
    const RegisterLinks links_;
    RecordedRun run_;
    std::unique_ptr<Part> part_;
    uint64_t stretch_begin_ = 0, stretch_end_ = 0;
    // The registers that the last instruction found.
    Cells before_;
    // What the function knows about memory since the last call.
    std::unordered_map<uint64_t, uint8_t> memory_;
};

RecordedCalls::RecordedCalls(const trace::Store &store, const trace::Mapping &mapping,
                             const std::vector<const Code *> &functions, trace::Progress *progress)
    : store_(store), mapping_(mapping)
{
    const trace::rxt::Config &config = store.recording().config();
    using trace::rxt::Capability;
    if (!config.has(Capability::registers))
        throw trace::UnavailableError("the recording has no registers");
    if (!config.has(Capability::reads) || !config.has(Capability::writes))
        throw trace::UnavailableError("the recording has no memory accesses");
    if (!mapping.is_usable())
        throw trace::UnavailableError(mapping.problem());
    for (const Code *code : functions)
    {
        starts_.emplace(code->start, functions_.size());
        functions_.push_back({code, list_instructions(*code), {}});
    }
    find_calls(progress);
    find_jumps(progress);
}

void RecordedCalls::find_calls(trace::Progress *progress)
{
    std::mutex mutex;
    store_.invocations(progress).visit(
        trace::Filter(),
        [&](const std::vector<const trace::Invocation *> &list)
        {
            std::vector<std::pair<size_t, uint64_t>> found;
            for (const trace::Invocation *each : list)
            {
                if (!each->first || !each->target)
                    continue;
                const uint32_t lane = store_.segments()[store_.segment_of(*each->first)].lane;
                const std::optional<uint64_t> address = mapping_.find_address(
                    lane, store_.instruction_of(*each->first), each->space, *each->target);
                const auto start = address ? starts_.find(*address) : starts_.end();
                if (start != starts_.end())
                    found.emplace_back(start->second, *each->first);
            }
            const std::lock_guard<std::mutex> lock(mutex);
            for (const auto &[function, event] : found)
                functions_[function].calls.push_back(event);
        },
        progress);
    for (Function &function : functions_)
        std::sort(function.calls.begin(), function.calls.end());
}

// The last call of a function is often a jump, which begins no invocation.
void RecordedCalls::find_jumps(trace::Progress *progress)
{
    std::optional<trace::Filter> filter;
    for (const Function &function : functions_)
        if (const auto one = mapping_.filter(function.code->start, function.code->start))
        {
            if (filter)
                filter->addresses.insert(filter->addresses.end(), one->addresses.begin(),
                                         one->addresses.end());
            else
                filter = one;
        }
    if (!filter)
        return;
    const trace::Query query(store_, *filter, progress);
    const std::vector<size_t> segments = query.segments();
    std::mutex mutex;
    std::vector<std::pair<size_t, uint64_t>> jumps;
    if (progress)
        progress->start(segments.size());
    trace::for_each_parallel(
        segments.size(),
        [&](size_t number)
        {
            const size_t segment = segments[number];
            const trace::Store::Segment &place = store_.segments()[segment];
            const std::shared_ptr<const trace::Section> section = store_.section(segment, false);
            SectionAddresses addresses(store_, mapping_, segment, *section);
            std::vector<std::pair<size_t, uint64_t>> found;
            for (const uint32_t position : query.positions(segment, section))
            {
                // What comes before the chunk is another question, and not worth it.
                if (position == section->span_at(position).begin)
                    continue;
                const std::optional<uint64_t> address = addresses.find(position);
                const auto start = address ? starts_.find(*address) : starts_.end();
                if (start == starts_.end())
                    continue;
                const Function &function = functions_[start->second];
                const uint64_t event = place.first + position;
                const std::optional<uint64_t> before = addresses.find(position - 1);
                if (!std::binary_search(function.calls.begin(), function.calls.end(), event) &&
                    (!before || function.instructions.count(*before) == 0))
                    found.emplace_back(start->second, event);
            }
            const std::lock_guard<std::mutex> lock(mutex);
            jumps.insert(jumps.end(), found.begin(), found.end());
            trace::Progress::step(progress, 1);
        });
    for (const auto &[function, event] : jumps)
        functions_[function].calls.push_back(event);
    for (Function &function : functions_)
        std::sort(function.calls.begin(), function.calls.end());
}

std::optional<uint64_t> RecordedCalls::find(size_t function, uint64_t event) const
{
    const std::vector<uint64_t> &calls = functions_.at(function).calls;
    const trace::Invocations &all = store_.invocations();
    if (const uint64_t number = all.at(event); number != 0)
        if (const std::optional<uint64_t> first = all.get(number).first;
            first && std::binary_search(calls.begin(), calls.end(), *first))
            return first;
    // After a jump from another function, no call began here.
    const auto next = std::upper_bound(calls.begin(), calls.end(), event);
    return next == calls.begin() ? std::nullopt : std::optional(*std::prev(next));
}

RecordedRun RecordedCalls::read(size_t function, uint64_t event, size_t most_instructions) const
{
    return Reader(*this, functions_.at(function)).read(event, most_instructions);
}
} // namespace chernobog::symbolic
