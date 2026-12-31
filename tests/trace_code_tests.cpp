// Code that programs and machines write themselves. Models of them know what every
// instruction was and what had written it, and the recordings must show the same.
#include "trace/code_versions.hpp"
#include "trace/rxt/system.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <memory>
#include <set>

using namespace chernobog::trace;
using Writer = CodeSource::Kind;

namespace
{
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    // The first ones tell enough.
    if (++failures <= 40)
        std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    return false;
}

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t mixed = (state ^ state >> 30) * 0xbf58476d1ce4e5b9;
        mixed = (mixed ^ mixed >> 27) * 0x94d049bb133111eb;
        return mixed ^ mixed >> 31;
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
    bool one_of(uint64_t count) { return !below(count); }
};

// ---- What the models know ----

constexpr uint64_t page = rxt::page_size, region = 0x500000, program = 0x400000;

// An instruction of a lane. It can be the one after the last.
struct Moment
{
    uint32_t lane = 0;
    uint64_t instruction = 0;
};

struct Byte
{
    uint8_t value = 0;
    // The last write that is in the recording, and whether that has the contents.
    Writer writer = Writer::none;
    std::optional<uint8_t> recorded;
    Moment written;
    // Later writes have larger numbers.
    uint64_t order = 0;

    // Nothing is known any more.
    void forget() { *this = Byte{value, Writer::none, std::nullopt, {}, 0}; }
};

// Something that ran, and what is known about its memory then.
struct Run
{
    Moment moment;
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    // Instructions with equal places are in the same memory.
    std::string place;
    std::optional<uint64_t> physical;
    Writer writer = Writer::none;
    std::optional<Moment> written;
    // Whether something that ran at the same time can have written it.
    bool is_open = false;

    void leave_open()
    {
        writer = Writer::unknown;
        written = std::nullopt;
        is_open = true;
    }
    // Takes the last write of some of these bytes, if there is one.
    void find_writer(const std::vector<const Byte *> &memory)
    {
        const Byte *last = nullptr;
        bool differs = false;
        for (const Byte *const byte : memory)
        {
            if (byte->writer == Writer::none)
                continue;
            differs |= byte->recorded && *byte->recorded != byte->value;
            if (!last || byte->order > last->order)
                last = byte;
        }
        if (!last)
            return;
        writer = differs ? Writer::unknown : last->writer;
        written = last->written;
    }
};

class Model
{
  public:
    std::vector<Run> runs;

  protected:
    explicit Model(uint64_t seed) : random_{seed} {}

    // Few different ones, so that they repeat.
    uint8_t random_byte() { return uint8_t(0x90 + random_.below(3)); }
    std::vector<uint8_t> random_bytes(uint64_t size)
    {
        std::vector<uint8_t> bytes(size);
        for (uint8_t &byte : bytes)
            byte = random_byte();
        return bytes;
    }
    std::vector<Byte> random_memory(uint64_t size)
    {
        std::vector<Byte> memory(size);
        for (Byte &byte : memory)
            byte.value = random_byte();
        return memory;
    }
    // Near the start or the end of a page, or in two of them.
    uint64_t random_offset(uint64_t pages)
    {
        const uint64_t offset = random_.one_of(2) ? random_.below(12) : page - 6 + random_.below(6);
        return random_.below(pages) * page + offset;
    }
    void write(Byte &byte, Writer writer, const Moment &moment, uint8_t value, bool is_known)
    {
        byte = {value, writer, std::nullopt, moment, order_};
        if (is_known)
            byte.recorded = value;
    }
    static void step(rxt::LaneWriter &lane, uint64_t address, const std::vector<uint8_t> &bytes)
    {
        lane.instruction(lane.site(address, 64, {bytes.data(), bytes.size()}));
    }
    static void put_write(rxt::LaneWriter &lane, uint64_t address,
                          const std::vector<uint8_t> &bytes, bool is_known)
    {
        if (!is_known)
        {
            lane.unknown_access(true, address, bytes.size());
            return;
        }
        uint64_t value = 0;
        for (size_t at = 0; at < bytes.size(); ++at)
            value |= uint64_t(bytes[at]) << (8 * at);
        lane.access(true, address, unsigned(bytes.size()), value);
    }

    Random random_;
    uint64_t order_ = 0;
};

// ---- Programs ----

constexpr uint64_t page_count = 4;

struct Page
{
    bool is_there = true;
    // Whether all code in it must have been written.
    bool needs_writer = false;
};

// The memory of a process.
struct Space
{
    uint64_t process = 0, number = 0;
    std::vector<Byte> bytes;
    Page pages[page_count];
};

// Several processes. Some run in the same lane, and others separate from it.
class ProgramModel : public Model
{
  public:
    ProgramModel(rxt::RecordingWriter &file, uint64_t seed) : Model(seed), file_(file)
    {
        for (uint64_t count = 1 + random_.below(2); count; --count)
        {
            Lane lane;
            lane.writer = std::make_unique<rxt::LaneWriter>(file, "", 1);
            enter(lane, new_space());
            lanes_.push_back(std::move(lane));
        }
    }

    void run(size_t steps)
    {
        while (steps--)
        {
            Lane &lane = lanes_[random_.below(lanes_.size())];
            ++order_;
            const uint64_t kind = random_.below(24);
            if (kind < 1)
                map(lane);
            else if (kind < 2)
                change_silently(lane);
            else if (kind < 5)
                change(lane);
            else if (kind < 6)
            {
                if (random_.one_of(4))
                    leave_out(lane);
            }
            else if (kind < 7)
            {
                if (lanes_.size() < 5)
                    fork(lane);
            }
            else if (kind < 8)
                switch_process(lane);
            else if (kind < 13)
                write_code(lane);
            else
                run_code(lane);
        }
        for (Lane &lane : lanes_)
            lane.writer->finish(rxt::EndReason::completed, "");
    }

  private:
    struct Lane
    {
        std::unique_ptr<rxt::LaneWriter> writer;
        std::vector<Space> spaces;
        size_t current = 0;
        // Whether something was left out in front of the next instruction.
        bool is_after_gap = false;

        Space &space() { return spaces[current]; }
        Moment now() const { return {writer->number(), writer->instructions()}; }
    };

    static void step(Lane &lane, uint64_t address = program,
                     const std::vector<uint8_t> &bytes = {0x90})
    {
        Model::step(*lane.writer, address, bytes);
        lane.is_after_gap = false;
    }

    // ---- Processes ----

    Space new_space()
    {
        Space space;
        space.process = space.number = ++processes_;
        space.bytes = random_memory(page_count * page);
        return space;
    }
    static void tell_process(Lane &lane)
    {
        Output process;
        process.varint(lane.space().process);
        process.varint(lane.space().number);
        lane.writer->system_event(rxt::system_code::process, std::move(process));
        step(lane);
    }
    static void enter(Lane &lane, Space space)
    {
        lane.spaces.push_back(std::move(space));
        lane.current = lane.spaces.size() - 1;
        tell_process(lane);
    }
    void switch_process(Lane &lane)
    {
        if (lane.spaces.size() < 2)
        {
            enter(lane, new_space());
            return;
        }
        lane.current = random_.below(lane.spaces.size());
        tell_process(lane);
    }
    // A child goes on in its own lane with a copy of the memory.
    void fork(Lane &parent)
    {
        step(parent);
        Space copy = parent.space();
        copy.process = ++processes_;
        const Moment moment = parent.now();
        Lane child;
        child.writer = std::make_unique<rxt::LaneWriter>(
            file_, "", 2, rxt::Origin{moment.lane, moment.instruction, 0});
        if (random_.one_of(4))
        {
            child.writer->gap(3);
            for (Byte &byte : copy.bytes)
                byte.forget();
        }
        enter(child, std::move(copy));
        lanes_.push_back(std::move(child));
    }

    // ---- Memory ----

    // Some pages get other contents, which nothing has written.
    void map(Lane &lane)
    {
        const uint64_t first = random_.below(page_count),
                       count = 1 + random_.below(page_count - first);
        const bool goes_away = random_.one_of(5), has_file = random_.one_of(2),
                   is_shared = random_.one_of(3);
        const bool is_new = lane.writer->instructions() && !lane.is_after_gap;
        for (uint64_t at = first; at < first + count; ++at)
        {
            lane.space().pages[at] = {!goes_away, (!has_file || is_shared) && is_new};
            for (uint64_t offset = at * page; offset < (at + 1) * page; ++offset)
                lane.space().bytes[offset] = Byte{random_byte(), Writer::none, std::nullopt, {}, 0};
        }
        Output event;
        event.varint(region + first * page);
        event.varint(count * page);
        if (!goes_away)
        {
            event.varint(rxt::access::read | rxt::access::write | rxt::access::execute |
                         (is_shared ? rxt::access::shared : 0));
            event.varint(has_file);
            if (has_file)
                event.varint(0x1000);
            event.text(has_file ? "/lib/code" : "");
        }
        lane.writer->system_event(goes_away ? rxt::system_code::unmapped : rxt::system_code::mapped,
                                  std::move(event));
        step(lane);
    }

    // An offset of bytes that are there.
    std::optional<uint64_t> find_place(Lane &lane, uint64_t size)
    {
        const uint64_t offset = random_offset(page_count), last = offset + size - 1;
        if (last >= page_count * page || !lane.space().pages[offset / page].is_there ||
            !lane.space().pages[last / page].is_there)
            return std::nullopt;
        return offset;
    }
    // Something that the recording does not have.
    void change_silently(Lane &lane)
    {
        const uint64_t size = 1 + random_.below(4);
        if (const std::optional<uint64_t> offset = find_place(lane, size))
            for (uint64_t at = 0; at < size; ++at)
                lane.space().bytes[*offset + at].value = random_byte();
    }
    void change(Lane &lane)
    {
        if (random_.one_of(12))
        {
            // Nobody knows what happened to the memory of this process.
            lane.writer->memory_unknown(0, ~uint64_t(0));
            for (Byte &byte : lane.space().bytes)
                byte.forget();
            return;
        }
        const uint64_t size = 1 + random_.below(20);
        const std::optional<uint64_t> offset = find_place(lane, size);
        if (!offset)
            return;
        const bool is_known = !random_.one_of(4);
        const std::vector<uint8_t> bytes = random_bytes(size);
        for (uint64_t at = 0; at < size; ++at)
            write(lane.space().bytes[*offset + at], Writer::system, lane.now(), bytes[at],
                  is_known);
        if (is_known)
            lane.writer->memory(region + *offset, {bytes.data(), bytes.size()});
        else
            lane.writer->memory_unknown(region + *offset, size);
    }
    void leave_out(Lane &lane)
    {
        lane.writer->gap(5);
        lane.is_after_gap = true;
        for (Space &space : lane.spaces)
            for (Byte &byte : space.bytes)
                byte.forget();
        // The recorder finds out about it later.
        if (random_.one_of(2))
            map(lane);
    }

    // ---- Code ----

    void write_code(Lane &lane)
    {
        const Moment moment = lane.now();
        for (uint64_t count = 1 + random_.below(2); count; --count)
        {
            ++order_;
            const uint64_t size = 1 + random_.below(8);
            const std::optional<uint64_t> offset = find_place(lane, size);
            if (!offset)
                continue;
            const std::vector<uint8_t> bytes = random_bytes(size);
            const bool is_known = !random_.one_of(8);
            put_write(*lane.writer, region + *offset, bytes, is_known);
            for (uint64_t at = 0; at < size; ++at)
                write(lane.space().bytes[*offset + at], Writer::instruction, moment, bytes[at],
                      is_known);
        }
        step(lane, program + 1 + random_.below(3));
    }
    void run_code(Lane &lane)
    {
        const uint64_t size = 1 + random_.below(6);
        const std::optional<uint64_t> offset = find_place(lane, size);
        if (!offset)
            return;
        Run run;
        run.moment = lane.now();
        run.address = region + *offset;
        run.place = std::to_string(run.moment.lane) + "/" + std::to_string(lane.space().number) +
                    "/" + std::to_string(run.address);
        std::vector<const Byte *> memory;
        for (uint64_t at = *offset; at < *offset + size; ++at)
        {
            memory.push_back(&lane.space().bytes[at]);
            run.bytes.push_back(memory.back()->value);
            if (lane.space().pages[at / page].needs_writer)
                run.writer = Writer::unknown;
        }
        run.find_writer(memory);
        step(lane, run.address, run.bytes);
        runs.push_back(std::move(run));
    }

    rxt::RecordingWriter &file_;
    std::vector<Lane> lanes_;
    uint64_t processes_ = 0;
};

// ---- Threads ----

// Threads of one process that run at the same time. Each has a lane, which does not tell
// what the others did before.
class ThreadModel : public Model
{
  public:
    ThreadModel(rxt::RecordingWriter &file, uint64_t seed)
        : Model(seed), memory_(random_memory(page_count * page))
    {
        for (uint64_t count = 2 + random_.below(3); count; --count)
        {
            Thread &thread = threads_.emplace_back();
            thread.lane = std::make_unique<rxt::LaneWriter>(file, "", count);
            thread.bytes.resize(memory_.size());
            Output process;
            process.varint(uint64_t(77));
            process.varint(uint64_t(5));
            thread.lane->system_event(rxt::system_code::process, std::move(process));
            step(*thread.lane, program, {0x90});
        }
    }

    void run(size_t steps)
    {
        while (steps--)
        {
            Thread &thread = threads_[random_.below(threads_.size())];
            ++order_;
            const uint64_t kind = random_.below(24);
            if (kind < 1 && random_.one_of(4))
                map(thread);
            else if (kind < 2 && random_.one_of(6))
                leave_out(thread);
            else if (kind < 4)
                change(thread);
            else if (kind < 8)
                write_code(thread);
            else
                run_code(thread);
        }
        for (Thread &thread : threads_)
            thread.lane->finish(rxt::EndReason::completed, "");
        // Something that another thread did later can have been earlier.
        for (size_t at = 0; at < runs.size(); ++at)
            finish_run(runs[at], offsets_[at]);
    }

  private:
    struct Thread
    {
        std::unique_ptr<rxt::LaneWriter> lane;
        // What the lane has. The values are not used.
        std::vector<Byte> bytes;
        // Bytes that it has ever changed.
        std::set<uint64_t> changed;
        // Pages that needed a writer when the lane mapped them last.
        bool needs_writer[page_count] = {};
        bool is_after_gap = false;

        Moment now() const { return {lane->number(), lane->instructions()}; }
    };

    void run_one(Thread &thread, uint64_t address, const std::vector<uint8_t> &bytes)
    {
        step(*thread.lane, address, bytes);
        thread.is_after_gap = false;
    }
    void map(Thread &thread)
    {
        const uint64_t number = random_.below(page_count);
        const bool has_name = random_.one_of(2);
        for (uint64_t at = number * page; at < (number + 1) * page; ++at)
        {
            memory_[at].value = random_byte();
            thread.bytes[at].forget();
        }
        thread.needs_writer[number] = !has_name && !thread.is_after_gap;
        Output event;
        event.varint(region + number * page);
        event.varint(page);
        event.varint(rxt::access::read | rxt::access::write | rxt::access::execute);
        event.varint(uint64_t(0));
        event.text(has_name ? "/lib/code" : "");
        thread.lane->system_event(rxt::system_code::mapped, std::move(event));
        run_one(thread, program, {0x90});
    }
    void leave_out(Thread &thread)
    {
        thread.lane->gap(5);
        thread.is_after_gap = true;
        for (Byte &byte : thread.bytes)
            byte.forget();
    }
    void set(Thread &thread, uint64_t offset, uint8_t value, Writer writer, bool is_known)
    {
        memory_[offset].value = value;
        write(thread.bytes[offset], writer, thread.now(), value, is_known);
        thread.changed.insert(offset);
    }
    void change(Thread &thread)
    {
        const uint64_t size = 1 + random_.below(8), offset = random_offset(page_count - 1);
        const std::vector<uint8_t> bytes = random_bytes(size);
        for (uint64_t at = 0; at < size; ++at)
            set(thread, offset + at, bytes[at], Writer::system, true);
        thread.lane->memory(region + offset, {bytes.data(), bytes.size()});
    }
    void write_code(Thread &thread)
    {
        const uint64_t size = 1 + random_.below(8), offset = random_offset(page_count - 1);
        const std::vector<uint8_t> bytes = random_bytes(size);
        const bool is_known = !random_.one_of(8);
        put_write(*thread.lane, region + offset, bytes, is_known);
        for (uint64_t at = 0; at < size; ++at)
            set(thread, offset + at, bytes[at], Writer::instruction, is_known);
        run_one(thread, program, {0x90});
    }
    void run_code(Thread &thread)
    {
        const uint64_t size = 1 + random_.below(6), offset = random_offset(page_count - 1);
        Run run;
        run.moment = thread.now();
        run.address = region + offset;
        run.place = std::to_string(run.address);
        std::vector<const Byte *> memory;
        for (uint64_t at = offset; at < offset + size; ++at)
        {
            Byte &byte = thread.bytes[at];
            byte.value = memory_[at].value;
            memory.push_back(&byte);
            run.bytes.push_back(byte.value);
            if (thread.needs_writer[at / page])
                run.writer = Writer::unknown;
        }
        run.find_writer(memory);
        run_one(thread, run.address, run.bytes);
        runs.push_back(std::move(run));
        offsets_.push_back(offset);
    }
    void finish_run(Run &run, uint64_t offset) const
    {
        if (run.writer == Writer::unknown)
            return;
        for (const Thread &thread : threads_)
        {
            if (thread.lane->number() == run.moment.lane)
                continue;
            const auto change = thread.changed.lower_bound(offset);
            bool is_open = change != thread.changed.end() && *change < offset + run.bytes.size();
            for (uint64_t at = offset; at < offset + run.bytes.size(); ++at)
                is_open |= run.writer == Writer::none && thread.needs_writer[at / page];
            if (!is_open)
                continue;
            run.leave_open();
            return;
        }
    }

    std::vector<Byte> memory_;
    std::vector<Thread> threads_;
    // Of the first byte of each run.
    std::vector<uint64_t> offsets_;
};

// ---- Machines ----

// One with two address spaces, which find the same memory at several addresses. The last
// frame is a device.
class MachineModel : public Model
{
  public:
    MachineModel(rxt::RecordingWriter &file, uint64_t seed)
        : Model(seed), memory_(random_memory(frame_count * page))
    {
        for (uint64_t count = 1 + (seed % 3 == 0) * (1 + random_.below(2)); count; --count)
        {
            Cpu &cpu = cpus_.emplace_back();
            cpu.lane = std::make_unique<rxt::LaneWriter>(file, "", count);
            cpu.bytes.resize(memory_.size());
            select(cpu, 0);
        }
    }

    void run(size_t steps)
    {
        while (steps--)
        {
            Cpu &cpu = cpus_[random_.below(cpus_.size())];
            ++order_;
            const uint64_t kind = random_.below(24);
            if (kind < 1)
                select(cpu, random_.below(2));
            else if (kind < 4)
                tell(cpu, random_.below(virtual_count), true);
            else if (kind < 5)
                tell(cpu, random_.below(virtual_count), false);
            else if (kind < 6)
                memory_[random_offset(frame_count)].value = random_byte();
            else if (kind < 8)
                store(cpu);
            else if (kind < 9)
            {
                if (random_.one_of(8))
                    forget(cpu);
            }
            else if (kind < 14)
                write_code(cpu);
            else
                run_code(cpu);
        }
        for (Cpu &cpu : cpus_)
            cpu.lane->finish(rxt::EndReason::completed, "");
        // Something that another CPU did later can have been earlier.
        for (size_t at = 0; at < runs.size(); ++at)
            finish_run(runs[at], used_[at]);
    }

  private:
    static constexpr uint64_t frame_count = 3, virtual_count = 7;

    // They run at the same time, so that each has a lane.
    struct Cpu
    {
        std::unique_ptr<rxt::LaneWriter> lane;
        uint64_t root = 0;
        // Frames by the address space, or 2 for both, and the number of the page.
        std::map<std::pair<uint64_t, uint64_t>, uint64_t> told;
        // What the lane has about each byte of the memory. The values are not used.
        std::vector<Byte> bytes;
        // Bytes that it has ever changed.
        std::set<uint64_t> changed;

        Moment now() const { return {lane->number(), lane->instructions()}; }
    };

    static void select(Cpu &cpu, uint64_t root)
    {
        cpu.root = root;
        Output event;
        for (const uint64_t field : {uint64_t(1), 0x1000 * (1 + root), uint64_t(0), root})
            event.varint(field);
        cpu.lane->system_event(rxt::system_code::translation, std::move(event));
    }
    // The upper pages belong to both address spaces.
    static std::pair<uint64_t, uint64_t> key_of(const Cpu &cpu, uint64_t number)
    {
        return {number < 4 ? cpu.root : 2, number};
    }
    void tell(Cpu &cpu, uint64_t number, bool is_mapped)
    {
        const uint64_t frame = random_.below(frame_count + 1);
        const bool is_device = frame == frame_count;
        Output event;
        event.varint(region / page + number);
        event.varint(uint64_t(number < 4 ? rxt::Reach::root : rxt::Reach::everywhere) |
                     (is_mapped ? 4 : 0) | (is_mapped && is_device ? 8 : 0));
        if (is_mapped)
            event.varint(frame);
        cpu.lane->system_event(rxt::system_code::page, std::move(event));
        if (is_mapped)
            cpu.told[key_of(cpu, number)] = frame;
        else
            cpu.told.erase(key_of(cpu, number));
    }
    // The physical address, which is behind the memory for a device.
    static std::optional<uint64_t> find(const Cpu &cpu, uint64_t offset)
    {
        const auto found = cpu.told.find(key_of(cpu, offset / page));
        if (found == cpu.told.end())
            return std::nullopt;
        return found->second * page + offset % page;
    }
    void set(Cpu &cpu, uint64_t address, uint8_t value, Writer writer, bool is_known)
    {
        memory_[address].value = value;
        write(cpu.bytes[address], writer, cpu.now(), value, is_known);
        cpu.changed.insert(address);
    }

    // A device writes.
    void store(Cpu &cpu)
    {
        const uint64_t size = 1 + random_.below(20), address = random_offset(frame_count);
        if (address + size > memory_.size())
            return;
        const bool is_known = !random_.one_of(4);
        const std::vector<uint8_t> bytes = random_bytes(size);
        for (uint64_t at = 0; at < size; ++at)
            set(cpu, address + at, bytes[at], Writer::system, is_known);
        Output event;
        event.varint(address);
        event.varint(size);
        event.varint(is_known ? size : 0);
        if (is_known)
            event.raw({bytes.data(), bytes.size()});
        cpu.lane->system_event(rxt::system_code::stored, std::move(event));
    }
    void forget(Cpu &cpu)
    {
        if (random_.one_of(2))
            cpu.lane->gap(7);
        else
            cpu.lane->memory_unknown(0, ~uint64_t(0));
        cpu.told.clear();
        for (Byte &byte : cpu.bytes)
            byte.forget();
    }

    void write_code(Cpu &cpu)
    {
        const uint64_t size = 1 + random_.below(8), offset = random_offset(virtual_count - 1);
        const std::vector<uint8_t> bytes = random_bytes(size);
        const bool is_known = !random_.one_of(8);
        put_write(*cpu.lane, region + offset, bytes, is_known);
        for (uint64_t at = 0; at < size; ++at)
        {
            const std::optional<uint64_t> place = find(cpu, offset + at);
            if (place && *place < memory_.size())
                set(cpu, *place, bytes[at], Writer::instruction, is_known);
        }
        step(*cpu.lane, program, {0x90});
    }
    void run_code(Cpu &cpu)
    {
        const uint64_t size = 1 + random_.below(6), offset = random_offset(virtual_count - 1);
        Run run;
        run.moment = cpu.now();
        run.address = region + offset;
        std::vector<const Byte *> memory;
        std::vector<uint64_t> used;
        for (uint64_t at = offset; at < offset + size; ++at)
        {
            const std::optional<uint64_t> place = find(cpu, at);
            if (!place)
                run.writer = Writer::no_page;
            const bool is_memory = place && *place < memory_.size();
            if (is_memory)
            {
                cpu.bytes[*place].value = memory_[*place].value;
                memory.push_back(&cpu.bytes[*place]);
                used.push_back(*place);
            }
            if (is_memory && at == offset)
                run.physical = place;
            run.bytes.push_back(is_memory ? memory.back()->value : random_byte());
        }
        run.place = run.physical ? "physical/" + std::to_string(*run.physical)
                                 : std::to_string(cpu.root) + "/" + std::to_string(run.address);
        run.find_writer(memory);
        step(*cpu.lane, run.address, run.bytes);
        runs.push_back(std::move(run));
        used_.push_back(std::move(used));
    }
    void finish_run(Run &run, const std::vector<uint64_t> &used) const
    {
        if (run.writer == Writer::unknown)
            return;
        for (const Cpu &cpu : cpus_)
        {
            const bool is_open = std::any_of(used.begin(), used.end(), [&](uint64_t address)
                                             { return cpu.changed.count(address); });
            if (!is_open || cpu.lane->number() == run.moment.lane)
                continue;
            run.leave_open();
            return;
        }
    }

    std::vector<Byte> memory_;
    std::vector<Cpu> cpus_;
    // The places of the bytes of each run.
    std::vector<std::vector<uint64_t>> used_;
};

// ---- Comparison ----

// How often the models have shown each kind of writer, and an instruction that comes from
// the origin of its lane, that can come from another thread, or that had other versions.
uint64_t writers[5] = {}, from_origin = 0, from_others = 0, changed = 0;

struct Expected
{
    const Run *run = nullptr;
    uint64_t executions = 0, first = 0, last = 0;
    uint32_t versions = 1;
};

std::string describe(uint64_t address, Bytes bytes, uint64_t executions, uint64_t first,
                     uint64_t last, uint32_t versions, Writer writer,
                     const std::optional<uint64_t> &written, const std::optional<uint64_t> &place)
{
    const auto number = [](const std::optional<uint64_t> &value)
    { return value ? std::to_string(*value) : std::string("-"); };
    constexpr const char *names[] = {"nothing", "an instruction", "the system", "something",
                                     "no page"};
    std::string text = std::to_string(address - region) + ":";
    for (const uint8_t byte : bytes)
        text += " " + std::to_string(byte - 0x90);
    return text + ", " + std::to_string(executions) + " times from " + std::to_string(first) +
           " to " + std::to_string(last) + ", " + std::to_string(versions) +
           " versions, written by " + names[size_t(writer)] + " at " + number(written) + ", in " +
           number(place);
}

std::vector<std::string> list_expected(const Store &store, const std::vector<Run> &runs,
                                       const Filter &filter)
{
    const auto event_of = [&](const Moment &moment)
    { return store.event_of(moment.lane, moment.instruction); };
    using Key = std::pair<uint64_t, std::vector<uint8_t>>;
    std::vector<std::map<Key, Expected>> lanes(store.recording().lanes().size());
    for (const Run &run : runs)
    {
        const uint64_t event = *event_of(run.moment);
        if (event < filter.begin || event >= filter.end ||
            (filter.lane && *filter.lane != run.moment.lane))
            continue;
        // They are in the order of their lane.
        Expected &entry = lanes[run.moment.lane][{run.address, run.bytes}];
        if (!entry.executions++)
        {
            entry.run = &run;
            entry.first = event;
        }
        entry.last = event;
    }
    std::map<std::string, std::set<std::vector<uint8_t>>> places;
    for (const auto &lane : lanes)
        for (const auto &[key, entry] : lane)
            places[entry.run->place].insert(key.second);
    std::map<Key, Expected> joined;
    for (const auto &lane : lanes)
        for (auto [key, entry] : lane)
        {
            const std::set<std::vector<uint8_t>> &all = places[entry.run->place];
            // Those that begin another one can be the same bytes.
            entry.versions = uint32_t(
                std::count_if(all.begin(), all.end(),
                              [&](const std::vector<uint8_t> &one)
                              {
                                  return std::none_of(all.begin(), all.end(),
                                                      [&](const std::vector<uint8_t> &other)
                                                      {
                                                          return other.size() > one.size() &&
                                                                 std::equal(one.begin(), one.end(),
                                                                            other.begin());
                                                      });
                              }));
            const auto [known, is_new] = joined.try_emplace(key, entry);
            if (is_new)
                continue;
            Expected &sum = known->second;
            if (entry.first < sum.first)
            {
                sum.first = entry.first;
                sum.run = entry.run;
            }
            sum.executions += entry.executions;
            sum.last = std::max(sum.last, entry.last);
            sum.versions = std::max(sum.versions, entry.versions);
        }
    std::map<std::pair<uint64_t, uint64_t>, std::string> rows;
    for (const auto &[key, entry] : joined)
    {
        const Run &run = *entry.run;
        ++writers[size_t(run.writer)];
        from_origin += run.written && run.written->lane != run.moment.lane;
        from_others += run.is_open;
        changed += entry.versions > 1;
        rows[{key.first, entry.first}] =
            describe(key.first, {key.second.data(), key.second.size()}, entry.executions,
                     entry.first, entry.last, entry.versions, run.writer,
                     run.written ? event_of(*run.written) : std::nullopt, run.physical);
    }
    std::vector<std::string> list;
    for (const auto &row : rows)
        list.push_back(row.second);
    return list;
}

void compare(const Store &store, const std::vector<Run> &runs, Filter filter,
             const std::string &title)
{
    const std::vector<std::string> expected = list_expected(store, runs, filter);
    // The other code of the program is not interesting.
    filter.addresses = {{region, region + 0xfffff}};
    std::vector<std::string> found;
    for (const CodeVersion &version : find_versions(store, filter))
    {
        const std::optional<uint64_t> place = version.place.is_physical
                                                  ? std::optional<uint64_t>(version.place.address)
                                                  : std::nullopt;
        const rxt::Form &form = *version.form;
        found.push_back(describe(form.address, {form.bytes.begin(), form.bytes.size()},
                                 version.executions, version.first, version.last, version.versions,
                                 version.source.kind, version.source.event, place));
    }
    if (!check(found.size() == expected.size(), title + std::to_string(found.size()) +
                                                    " rows instead of " +
                                                    std::to_string(expected.size())))
        return;
    for (size_t at = 0; at < found.size(); ++at)
        if (!check(found[at] == expected[at], title + "row " + std::to_string(at) + "\n  found  " +
                                                  found[at] + "\n  wanted " + expected[at]))
            return;
}

rxt::Config make_config(uint32_t chunk, bool is_machine)
{
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::reads, Capability::writes,
          Capability::external_writes, Capability::outcomes, Capability::transitions})
        config.capabilities |= uint64_t(capability);
    config.capabilities |= uint64_t(is_machine ? Capability::translations : Capability::mappings);
    config.chunk_instructions = chunk;
    return config;
}

template <class ModelKind>
void test_random(const std::string &name, uint64_t seed, bool is_machine = false)
{
    const uint32_t chunk = uint32_t(seed % 5 ? 20 + seed % 200 : 1 + seed % 11);
    const std::string title =
        name + " with seed " + std::to_string(seed) + ", chunks of " + std::to_string(chunk) + ": ";
    const auto bytes = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file([&](Bytes part)
                              { bytes->insert(bytes->end(), part.begin(), part.end()); },
                              make_config(chunk, is_machine));
    ModelKind model(file, seed);
    model.run(100 + seed % 900);
    file.finish();
    const Store store(bytes, {bytes->data(), bytes->size()});

    compare(store, model.runs, {}, title);
    Random random{seed};
    Filter filter;
    filter.begin = random.below(store.events());
    filter.end = filter.begin + 1 + random.below(store.events());
    compare(store, model.runs, filter, title + "some events, ");
    filter = {};
    filter.lane = uint32_t(random.below(store.recording().lanes().size()));
    compare(store, model.runs, filter, title + "one lane, ");
}

// ---- What a recording does not have ----

void test_capabilities()
{
    const auto find = [](rxt::Capability missing)
    {
        const auto bytes = std::make_shared<std::vector<uint8_t>>();
        rxt::Config config = make_config(100, false);
        config.capabilities &= ~uint64_t(missing);
        rxt::RecordingWriter file(
            [&](Bytes part) { bytes->insert(bytes->end(), part.begin(), part.end()); }, config);
        rxt::LaneWriter lane(file, "", 1);
        for (const uint8_t code : {0x90, 0x91, 0x90})
        {
            lane.access(true, region, 1, code);
            lane.instruction(lane.site(program, 64, {&code, 1}));
            lane.instruction(lane.site(region, 64, {&code, 1}));
        }
        lane.finish(rxt::EndReason::completed, "");
        file.finish();
        const auto store =
            std::make_shared<const Store>(bytes, Bytes{bytes->data(), bytes->size()});
        Filter filter;
        filter.addresses = {{region, region}};
        return std::make_pair(store, find_versions(*store, filter));
    };
    const auto [store, versions] = find(rxt::Capability::writes);
    check(versions.size() == 2 && versions[0].versions == 2 &&
              versions[0].source.kind == Writer::none && versions[0].is_made(),
          "versions without the memory writes");
    bool is_refused = false;
    try
    {
        find(rxt::Capability::instruction_bytes);
    }
    catch (const UnavailableError &)
    {
        is_refused = true;
    }
    check(is_refused, "a recording without the bytes of instructions");
}
} // namespace

int main(int argc, char **argv)
{
    const uint64_t first = argc == 3 ? std::strtoull(argv[1], nullptr, 0) : 1;
    const uint64_t count = argc == 3 ? std::strtoull(argv[2], nullptr, 0) : 400;
    test_capabilities();
    for (uint64_t seed = first; seed < first + count; ++seed)
    {
        test_random<ProgramModel>("program", seed);
        test_random<ThreadModel>("threads", seed);
        test_random<MachineModel>("machine", seed, true);
    }
    std::string text;
    for (const auto &[name, seen] :
         {std::pair("nothing", writers[0]), std::pair("an instruction", writers[1]),
          std::pair("the system", writers[2]), std::pair("something", writers[3]),
          std::pair("no page", writers[4]), std::pair("an origin", from_origin),
          std::pair("another thread", from_others), std::pair("other versions", changed)})
    {
        text += std::string(text.empty() ? "" : ", ") + name + " " + std::to_string(seen);
        check(count < 100 || seen > 1000, "the models have too little: " + text);
    }
    if (!failures)
        std::printf("trace code tests passed: %s\n", text.c_str());
    return failures != 0;
}
