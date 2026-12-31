#include "translation_check.hpp"
#include "symbolic/code/machine.hpp"
#include "trace/accesses.hpp"
#include "trace/register_part.hpp"
#include <algorithm>
#include <cctype>
#include <map>
#include <mutex>
#include <unordered_map>

namespace chernobog::symbolic
{
namespace
{
constexpr size_t most_problems = 4;

// Where a recording has a register of the code.
struct Link
{
    Place place;
    std::string name;
    trace::RegisterPart part;
    // Only one bit of it, which the code has as a byte.
    std::optional<unsigned> bit;
};

struct Links
{
    std::vector<Link> list;
    std::vector<std::string> missing;
    // The bits of each cell that a register of the code has.
    std::vector<uint64_t> covered;
};

std::optional<Link> find_link(const trace::rxt::Architecture &architecture, const Register &found)
{
    Link link;
    link.place = found.place;
    link.name = found.name;
    try
    {
        link.part = trace::find_register(architecture, found.name);
        if (link.part.size < found.place.size)
            return std::nullopt;
        link.part.size = uint8_t(found.place.size);
        return link;
    }
    catch (const std::invalid_argument &)
    {
    }
    catch (const trace::UnavailableError &)
    {
        return std::nullopt;
    }
    std::string wanted = found.name;
    std::transform(wanted.begin(), wanted.end(), wanted.begin(),
                   [](unsigned char letter) { return char(std::toupper(letter)); });
    for (const trace::rxt::Register &entry : architecture.registers)
        for (const trace::BitField &field : trace::describe_layout(architecture.isa, entry).fields)
            if (wanted == field.name && field.count == 1)
            {
                link.part = {entry.cell, 0, 8};
                link.bit = field.first;
                return link;
            }
    return std::nullopt;
}

Links find_links(const trace::rxt::Architecture &architecture, const Code &code)
{
    Links links;
    links.covered.resize(architecture.cells);
    for (const Register &found : code.registers)
    {
        if (found.is_temporary)
            continue;
        const std::optional<Link> link = find_link(architecture, found);
        if (!link)
        {
            links.missing.push_back(found.name);
            continue;
        }
        links.list.push_back(*link);
        if (link->bit)
            links.covered[link->part.cell] |= uint64_t(1) << *link->bit;
        else
            for (unsigned at = link->part.offset;
                 at < unsigned(link->part.offset) + link->part.size; ++at)
                links.covered[link->part.cell + at / 8] |= uint64_t(0xff) << (at % 8 * 8);
    }
    return links;
}

using Cells = std::vector<std::optional<uint64_t>>;

MaybeNumber read_link(const Link &link, const Cells &cells)
{
    if (link.bit)
    {
        const std::optional<uint64_t> cell = cells[link.part.cell];
        return cell ? MaybeNumber(Number(8, *cell >> *link.bit & 1)) : std::nullopt;
    }
    uint8_t bytes[Number::most_bits / 8];
    for (unsigned at = 0; at < link.part.size; ++at)
    {
        const unsigned byte = link.part.offset + at;
        const std::optional<uint64_t> cell = cells[link.part.cell + byte / 8];
        if (!cell)
            return std::nullopt;
        bytes[at] = uint8_t(*cell >> (byte % 8 * 8));
    }
    return Number::from_bytes(bytes, link.part.size);
}

std::string to_text(const MaybeNumber &number) { return number ? "0x" + number->to_text() : "?"; }
std::string to_text(uint64_t address) { return "0x" + Number(64, address).to_text(); }

// Memory as one recorded instruction found it and left it.
class RecordedWorld : public World
{
  public:
    using Bytes = std::map<uint64_t, std::optional<uint8_t>>;

    Bytes reads, writes;
    // What the code did.
    Bytes stored;
    std::vector<uint64_t> wrong_reads;
    std::set<std::string> named;
    // Whether it called a function, and which one.
    bool is_call = false;
    MaybeNumber target;
    bool lost_address = false, has_unknown_store = false;
    // Something without a model wrote to memory, too.
    bool has_other_stores = false;
    // From the database to the program while it ran.
    std::function<uint64_t(uint64_t)> relocate;

    void add(bool is_write, uint64_t address, uint64_t size, const uint8_t *bytes)
    {
        for (uint64_t at = 0; at < size; ++at)
        {
            const std::optional<uint8_t> byte = bytes ? std::optional(bytes[at]) : std::nullopt;
            // An instruction can read a place twice, and then both have the same.
            if (is_write)
                writes[address + at] = byte;
            else
                reads.emplace(address + at, byte);
        }
    }

    MaybeNumber load(const MaybeNumber &address, uint32_t bits) override
    {
        if (!address)
            return std::nullopt;
        uint8_t bytes[Number::most_bits / 8];
        bool is_known = true;
        for (uint32_t at = 0; at < bits / 8; ++at)
        {
            const uint64_t place = move(*address, at);
            const auto own = stored.find(place);
            const auto found = own != stored.end() ? own : reads.find(place);
            if (own == stored.end() && found == reads.end())
            {
                wrong_reads.push_back(address->low());
                return std::nullopt;
            }
            is_known &= found->second.has_value();
            bytes[at] = found->second.value_or(0);
        }
        return is_known ? MaybeNumber(Number::from_bytes(bytes, bits / 8)) : std::nullopt;
    }

    void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) override
    {
        if (!address)
        {
            lost_address = true;
            return;
        }
        uint8_t bytes[Number::most_bits / 8] = {};
        if (value)
            value->to_bytes(bytes);
        else
            has_unknown_store = true;
        for (uint32_t at = 0; at < bits / 8; ++at)
            stored[move(*address, at)] = value ? std::optional(bytes[at]) : std::nullopt;
    }

    void call(const Call &call, const MaybeNumber &address, const std::vector<MaybeNumber> &,
              RegisterFile &) override
    {
        if (call.kind == Call::Kind::function)
        {
            is_call = true;
            target = address;
            return;
        }
        has_other_stores |= call.writes_memory;
        named.insert(call.name);
    }

    MaybeNumber name(const Step &, const Named &found, const std::vector<MaybeNumber> &) override
    {
        named.insert(found.name);
        return std::nullopt;
    }

    uint64_t locate(uint64_t address) override { return relocate(address); }

  private:
    // An address of 32 bits begins again after the last one.
    static uint64_t move(const Number &address, uint64_t distance)
    {
        return add_number(address, distance).low();
    }
    static Number add_number(const Number &address, uint64_t distance)
    {
        return symbolic::add(address, Number(address.bits(), distance));
    }
};

// Everything that is needed for the translation of one instruction.
struct Translation
{
    const Code *code = nullptr;
    const Links *links = nullptr;
    Position position;
};

class Comparison
{
  public:
    Comparison(const std::vector<Code> &functions, const trace::Store &store,
               const trace::Mapping &mapping, size_t most_runs)
        : store_(store), mapping_(mapping), most_runs_(most_runs)
    {
        const trace::rxt::Config &config = store.recording().config();
        using trace::rxt::Capability;
        if (!config.has(Capability::registers))
            throw trace::UnavailableError("the recording has no registers");
        if (!config.has(Capability::reads) || !config.has(Capability::writes))
            throw trace::UnavailableError("the recording has no memory accesses");
        links_.reserve(functions.size());
        for (const Code &code : functions)
        {
            links_.push_back(find_links(config.architecture, code));
            result_.not_recorded.insert(links_.back().missing.begin(), links_.back().missing.end());
            for (uint32_t block = 0; block < code.blocks.size(); ++block)
                for (uint32_t mark = 0; mark < code.blocks[block].marks.size(); ++mark)
                    translations_.emplace(code.blocks[block].marks[mark].address,
                                          Translation{&code, &links_.back(), {block, mark}});
        }
    }

    TranslationCheck run(trace::Progress *progress)
    {
        const std::optional<trace::Filter> filter = mapping_.filter();
        if (!filter)
            throw trace::UnavailableError(mapping_.problem());
        const trace::Query query(store_, *filter, progress);
        const std::vector<size_t> segments = query.segments();
        if (progress)
            progress->start(segments.size());
        trace::for_each_parallel(segments.size(),
                                 [&](size_t at)
                                 {
                                     read(query, segments[at]);
                                     trace::Progress::step(progress, 1);
                                 });
        for (auto &[address, found] : checks_)
            result_.instructions.push_back(std::move(found));
        return std::move(result_);
    }

  private:
    using Checks = std::map<uint64_t, InstructionCheck>;

    struct Candidate
    {
        uint64_t address = 0;
        const Translation *translation = nullptr;
        std::vector<uint32_t> positions;
    };

    void read(const trace::Query &query, size_t segment)
    {
        const trace::Store::Segment &place = store_.segments()[segment];
        const std::shared_ptr<const trace::Section> section = store_.section(segment, false);
        const trace::rxt::Forms &forms = store_.lane(place.lane).forms;
        const std::vector<trace::Stay> stays = store_.history().stays(segment, section->chunk);
        const auto space_at = [&](uint32_t position)
        {
            const auto stay =
                std::partition_point(stays.begin(), stays.end(),
                                     [&](const trace::Stay &each) { return each.end <= position; });
            return stay == stays.end() ? std::nullopt : stay->setting.space;
        };
        const uint64_t lane_event = store_.instruction_of(place.first);

        // The executions of each form that will be compared.
        std::unordered_map<uint32_t, Candidate> candidates;
        for (const uint32_t position : query.positions(segment, section))
        {
            const uint32_t form = section->path[position];
            const auto [found, is_new] = candidates.try_emplace(form);
            Candidate &candidate = found->second;
            if (is_new)
            {
                const uint64_t recorded = forms[section->chunk.forms()[form]].address;
                const std::optional<uint64_t> address = mapping_.find_address(
                    place.lane, lane_event + position, space_at(position), recorded);
                const auto translation =
                    address ? translations_.find(*address) : translations_.end();
                if (translation != translations_.end())
                {
                    candidate.address = *address;
                    candidate.translation = &translation->second;
                }
            }
            if (candidate.translation)
                candidate.positions.push_back(position);
        }
        Checks checks;
        std::vector<std::pair<uint32_t, const Candidate *>> wanted;
        for (const auto &[form, candidate] : candidates)
        {
            if (!candidate.translation)
                continue;
            InstructionCheck &check = checks[candidate.address];
            check.address = candidate.address;
            check.executions += candidate.positions.size();
            // They are spread over the whole part, because values change slowly.
            const size_t count = std::min(candidate.positions.size(), most_runs_);
            for (size_t at = 0; at < count; ++at)
                wanted.emplace_back(candidate.positions[at * candidate.positions.size() / count],
                                    &candidate);
        }
        std::sort(wanted.begin(), wanted.end());

        const trace::rxt::Architecture &architecture = store_.recording().config().architecture;
        const std::vector<trace::rxt::Event> &events = section->chunk.events();
        trace::rxt::Replay replay(section->chunk, forms, architecture);
        const auto read_cells = [&]
        {
            Cells cells(architecture.cells);
            for (size_t at = 0; at < cells.size(); ++at)
                cells[at] = replay.cell(at);
            return cells;
        };
        size_t event = 0;
        for (const auto &[position, candidate] : wanted)
        {
            replay.run_to(position);
            replay.prepare();
            const Cells before = read_cells();
            while (event < events.size() && events[event].position < position)
                ++event;
            bool is_complete = true;
            for (size_t at = event; at < events.size() && events[at].position == position; ++at)
                is_complete &= events[at].code != trace::rxt::EventCode::outcome;
            RecordedWorld world;
            const auto add =
                [&](bool is_write, uint64_t address, uint64_t size, const uint8_t *bytes)
            { world.add(is_write, address, size, bytes); };
            if (event < events.size() && events[event].position == position)
                event = trace::visit_transfers(events, event, replay, add);
            trace::rxt::Replay::Step step;
            replay.step(step);
            if (!is_complete)
                continue;
            const trace::rxt::Form &form = forms[section->chunk.forms()[section->path[position]]];
            trace::visit_accesses(form, step.values, add);
            world.relocate = [&, at = position](uint64_t address)
            {
                trace::Execution execution;
                execution.lane = place.lane;
                execution.instruction = lane_event + at;
                execution.form = &form;
                return mapping_.find_recorded(execution, {space_at(at), {}}, address)
                    .value_or(address);
            };
            std::optional<uint64_t> next;
            const trace::Span &span = section->span_at(position);
            const bool has_event = event < events.size() &&
                                   events[event].position == position + 1 &&
                                   !events[event].is_transfer();
            if (position + 1 < span.end && !has_event)
                next = forms[section->chunk.forms()[section->path[position + 1]]].address;
            compare(*candidate, place.first + position, before, read_cells(), next, world,
                    checks[candidate->address]);
        }

        const std::lock_guard<std::mutex> lock(mutex_);
        for (auto &[address, found] : checks)
            merge(checks_[address], std::move(found));
    }

    static void merge(InstructionCheck &sum, InstructionCheck &&found)
    {
        sum.address = found.address;
        sum.executions += found.executions;
        sum.compared += found.compared;
        sum.wrong += found.wrong;
        sum.is_call |= found.is_call;
        sum.unknown.insert(found.unknown.begin(), found.unknown.end());
        sum.named.insert(found.named.begin(), found.named.end());
        for (TranslationProblem &problem : found.problems)
            if (sum.problems.size() < most_problems)
                sum.problems.push_back(std::move(problem));
    }

    static void compare(const Candidate &candidate, uint64_t event, const Cells &before,
                        const Cells &after, const std::optional<uint64_t> &next,
                        RecordedWorld &world, InstructionCheck &check)
    {
        const Translation &translation = *candidate.translation;
        const Links &links = *translation.links;
        RegisterFile registers(translation.code->register_bytes);
        for (const Link &link : links.list)
            if (const MaybeNumber value = read_link(link, before))
                registers.write(link.place.offset, *value);
        const Outcome outcome =
            Machine(*translation.code, world, registers).execute(translation.position);

        std::vector<TranslationProblem> problems;
        const auto add = [&](std::string place, std::string recorded, std::string calculated)
        {
            problems.push_back(
                {event, std::move(place), std::move(recorded), std::move(calculated)});
        };
        ++check.compared;
        check.named.insert(world.named.begin(), world.named.end());
        check.is_call |= world.is_call;
        if (world.is_call)
        {
            // A call has the effects of everything until execution comes back. The recorded
            // instruction only gets to the function. It does not read the arguments.
            if (!world.target)
                check.unknown.insert("next instruction");
            else if (next && world.target->low() != *next)
                add("next instruction", to_text(*next), to_text(world.target));
        }
        else
        {
            // With a mask, the processor reads only the chosen parts of a vector.
            if (!world.wrong_reads.empty() && world.named.count("__readmask") != 0)
                check.unknown.insert("memory");
            else
                for (uint64_t address : world.wrong_reads)
                    add("memory", "not read", "read at " + to_text(address));
            compare_registers(links, before, after, registers, check, add);
            compare_memory(world, check, add);
            compare_next(outcome, next, world, check, add);
        }
        check.wrong += !problems.empty();
        for (TranslationProblem &problem : problems)
            if (check.problems.size() < most_problems)
                check.problems.push_back(std::move(problem));
    }

    template <typename Add>
    static void compare_registers(const Links &links, const Cells &before, const Cells &after,
                                  const RegisterFile &registers, InstructionCheck &check,
                                  const Add &add)
    {
        for (const Link &link : links.list)
        {
            const MaybeNumber recorded = read_link(link, after);
            const MaybeNumber calculated = registers.read(link.place);
            if (recorded && !calculated)
                check.unknown.insert(link.name);
            else if (recorded && *recorded != *calculated)
                add(link.name, to_text(recorded), to_text(calculated));
        }
        for (size_t at = 0; at < after.size(); ++at)
            if (before[at] && after[at] && links.covered[at] == 0 && *before[at] != *after[at])
                add("cell " + std::to_string(at), to_text(*after[at]), "not in the code");
    }

    template <typename Add>
    static void compare_memory(const RecordedWorld &world, InstructionCheck &check, const Add &add)
    {
        if (world.lost_address || world.has_unknown_store || world.has_other_stores)
            check.unknown.insert("memory");
        if (world.lost_address || world.has_other_stores)
            return;
        for (const auto &[address, byte] : world.writes)
        {
            const auto found = world.stored.find(address);
            if (found == world.stored.end())
                add("memory", "write at " + to_text(address), "nothing");
            else if (byte && found->second && *byte != *found->second)
                add("memory", to_text(address) + ": " + to_text(uint64_t(*byte)),
                    to_text(uint64_t(*found->second)));
            else
                continue;
            break;
        }
        for (const auto &[address, byte] : world.stored)
        {
            if (world.writes.count(address))
                continue;
            // CMPXCHG writes the old value when it does not exchange. A recording can leave that
            // out, because memory does not change.
            if (const auto before = world.reads.find(address);
                byte && before != world.reads.end() && before->second == byte)
                continue;
            add("memory", "nothing", "write at " + to_text(address));
            break;
        }
    }

    template <typename Add>
    static void compare_next(const Outcome &outcome, const std::optional<uint64_t> &next,
                             const RecordedWorld &world, InstructionCheck &check, const Add &add)
    {
        if (!next)
            return;
        switch (outcome.kind)
        {
        case Outcome::Kind::instruction:
            if (world.relocate(outcome.next) != *next)
                add("next instruction", to_text(*next), to_text(world.relocate(outcome.next)));
            break;
        case Outcome::Kind::computed:
            if (outcome.next != *next)
                add("next instruction", to_text(*next), to_text(outcome.next));
            break;
        case Outcome::Kind::stop:
            add("next instruction", to_text(*next), "none");
            break;
        case Outcome::Kind::unknown:
            check.unknown.insert("next instruction");
            break;
        }
    }

    const trace::Store &store_;
    const trace::Mapping &mapping_;
    size_t most_runs_;
    std::vector<Links> links_;
    // By the address in the database.
    std::unordered_map<uint64_t, Translation> translations_;
    TranslationCheck result_;
    std::mutex mutex_;
    Checks checks_;
};
} // namespace

TranslationCheck check_translation(const std::vector<Code> &functions, const trace::Store &store,
                                   const trace::Mapping &mapping, size_t most_runs,
                                   trace::Progress *progress)
{
    return Comparison(functions, store, mapping, most_runs).run(progress);
}
} // namespace chernobog::symbolic
