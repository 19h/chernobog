// Which instructions of two recordings correspond. Random programs run twice and decide
// sometimes in another way. They know which of their steps are the same ones.
#include "trace/comparison.hpp"
#include "trace/place_counts.hpp"
#include "trace/rxt/system.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <map>
#include <set>
#include <string>

using namespace chernobog::trace;
using Relation = AlignedRegion::Kind;

namespace
{
std::atomic<int> failures{0};

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    if (++failures <= 30)
        std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    return false;
}

uint64_t mix(uint64_t value)
{
    value += 0x9e3779b97f4a7c15;
    value = (value ^ value >> 30) * 0xbf58476d1ce4e5b9;
    value = (value ^ value >> 27) * 0x94d049bb133111eb;
    return value ^ value >> 31;
}
uint64_t mix(uint64_t one, uint64_t other) { return mix(mix(one) ^ other); }

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        return mix(state);
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
};

// ---- Programs ----

struct Statement
{
    enum class Kind
    {
        plain,
        // Has an address of the program in it.
        relocated,
        condition,
        loop,
        call,
        indirect
    };
    Kind kind = Kind::plain;
    // Counted from the start of the image, as all of them.
    uint64_t address = 0;
    // Of the jump behind the first branch or behind the body of the loop.
    uint64_t jump = 0;
    // The branches of a condition. A loop has only the first one.
    std::vector<Statement> blocks[2];
    // Numbers of functions, of which an indirect call takes one.
    std::vector<size_t> functions;
};

struct Function
{
    std::vector<Statement> body;
    // Where it begins, and its return.
    uint64_t begin = 0, end = 0;
};

constexpr uint64_t handler_begin = 0x100, image_size = 0x100000;

class Program
{
  public:
    explicit Program(uint64_t seed) : random_{seed}
    {
        const size_t count = 3 + random_.below(6);
        for (size_t number = 0; number < count; ++number)
        {
            address_ = 0x1000 * (number + 1);
            Function function;
            function.begin = address_;
            function.body = make_block(number, count, 0);
            function.end = address_;
            functions.push_back(std::move(function));
        }
    }

    std::vector<Function> functions;

  private:
    std::vector<Statement> make_block(size_t function, size_t count, int depth)
    {
        std::vector<Statement> block;
        for (uint64_t left = 1 + random_.below(depth ? 6 : 12); left; --left)
        {
            Statement statement;
            statement.address = address_;
            const uint64_t kind = random_.below(12);
            if (kind < 2 && depth < 3)
            {
                statement.kind = Statement::Kind::condition;
                address_ += 2;
                statement.blocks[0] = make_block(function, count, depth + 1);
                statement.jump = address_;
                address_ += 2;
                if (random_.below(2))
                    statement.blocks[1] = make_block(function, count, depth + 1);
            }
            else if (kind < 3 && depth < 2)
            {
                statement.kind = Statement::Kind::loop;
                address_ += 2;
                statement.blocks[0] = make_block(function, count, depth + 1);
                statement.jump = address_;
                address_ += 2;
            }
            else if (kind < 5 && function + 1 < count)
            {
                const bool is_direct = random_.below(3);
                statement.kind = is_direct ? Statement::Kind::call : Statement::Kind::indirect;
                address_ += is_direct ? 5 : 2;
                for (uint64_t more = is_direct ? 1 : 2 + random_.below(2); more; --more)
                    statement.functions.push_back(function + 1 +
                                                  random_.below(count - function - 1));
            }
            else if (kind < 6)
            {
                statement.kind = Statement::Kind::relocated;
                address_ += 9;
            }
            else
                ++address_;
            block.push_back(std::move(statement));
        }
        return block;
    }

    Random random_;
    uint64_t address_ = 0;
};

// ---- Executions ----

struct Behaviour
{
    // One of so many decisions is another one on the second side, or none.
    uint64_t change_rate = 0;
    bool has_handlers = false;
    // Whether only one function is recorded, with what it calls.
    bool has_windows = false;
    // Whether the recordings tell which instructions follow each other.
    bool has_calls = true;

    std::string name() const
    {
        return "one change in " + std::to_string(change_rate) + (has_handlers ? ", handlers" : "") +
               (has_windows ? ", windows" : "") + (has_calls ? "" : ", no calls");
    }
};

struct Executed
{
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    // Equal for the same step on both sides.
    uint64_t identity = 0;
    bool is_handler = false;
    // Whether it is the first one of a handler, or whether the thread goes on where it
    // was after this one.
    bool interrupts = false, resumes = false;
    // Whether instructions in front of it are not recorded.
    bool after_gap = false;
    // How often instructions of any thread were left out until then.
    uint64_t gaps = 0;
};

// What a thread runs.
class ThreadRun
{
  public:
    ThreadRun(const Program &program, const Behaviour &behaviour, uint64_t seed, uint64_t base,
              bool is_second)
        : program_(program), behaviour_(behaviour), seed_(seed), base_(base), is_second_(is_second),
          interrupts_{mix(seed, 77 + is_second)}
    {
    }

    std::vector<Executed> run(size_t function)
    {
        run_function(function, mix(seed_, function));
        return std::move(steps_);
    }

  private:
    static constexpr size_t most = 4000;

    uint64_t decide(uint64_t path, uint64_t choices)
    {
        const uint64_t choice = mix(seed_, path) % choices;
        const bool is_changed = is_second_ && behaviour_.change_rate &&
                                mix(seed_ + 1, path) % behaviour_.change_rate == 0;
        return is_changed ? (choice + 1 + mix(seed_ + 2, path) % (choices - 1)) % choices : choice;
    }
    void emit(uint64_t address, std::vector<uint8_t> bytes, uint64_t path)
    {
        if (steps_.size() >= most)
            return;
        if (behaviour_.has_windows && !depth_in_window_)
        {
            is_after_gap_ = !steps_.empty();
            return;
        }
        if (behaviour_.has_handlers && !steps_.empty() && interrupts_.below(60) == 0)
            interrupt();
        Executed step;
        step.address = address;
        step.bytes = std::move(bytes);
        step.identity = mix(path, address);
        step.after_gap = is_after_gap_;
        is_after_gap_ = false;
        steps_.push_back(std::move(step));
    }
    void interrupt()
    {
        const uint64_t length = 1 + interrupts_.below(5);
        for (uint64_t at = 0; at <= length; ++at)
        {
            Executed step;
            step.address = handler_begin + (at < length ? at : 0x80);
            step.bytes = {uint8_t(at < length ? 0x90 : 0xf4)};
            step.identity = interrupts_.next();
            step.is_handler = true;
            step.interrupts = !at;
            step.resumes = at == length;
            step.after_gap = !at && is_after_gap_;
            is_after_gap_ &= at != 0;
            steps_.push_back(std::move(step));
        }
    }
    void run_function(size_t number, uint64_t path)
    {
        // The recorded one is in the middle, so that some call it several times.
        const bool is_window = number == program_.functions.size() / 2;
        depth_in_window_ += is_window || depth_in_window_;
        run_block(program_.functions[number].body, path);
        emit(program_.functions[number].end, {0xc3}, path);
        depth_in_window_ -= depth_in_window_ != 0;
    }
    void run_block(const std::vector<Statement> &block, uint64_t path)
    {
        for (const Statement &statement : block)
        {
            if (steps_.size() >= most)
                return;
            run_statement(statement, path);
        }
    }
    void run_statement(const Statement &statement, uint64_t path)
    {
        const uint64_t here = mix(path, statement.address);
        switch (statement.kind)
        {
        case Statement::Kind::plain:
            emit(statement.address, {0x90}, path);
            break;
        case Statement::Kind::relocated:
        {
            std::vector<uint8_t> bytes{0xa1};
            for (int byte = 0; byte < 8; ++byte)
                bytes.push_back(uint8_t((base_ + 0x5678) >> (8 * byte)));
            emit(statement.address, std::move(bytes), path);
            break;
        }
        case Statement::Kind::condition:
        {
            const uint64_t branch = decide(here, 2);
            emit(statement.address, {0x74, 0}, path);
            run_block(statement.blocks[branch], here);
            if (!branch)
                emit(statement.jump, {0xeb, 0}, path);
            break;
        }
        case Statement::Kind::loop:
        {
            const uint64_t count = decide(here, 9);
            for (uint64_t round = 0; round <= count; ++round)
            {
                emit(statement.address, {0x74, 0}, mix(here, round));
                if (round == count)
                    break;
                run_block(statement.blocks[0], mix(here, round));
                emit(statement.jump, {0xeb, 0}, mix(here, round));
            }
            break;
        }
        case Statement::Kind::call:
        case Statement::Kind::indirect:
        {
            const bool is_direct = statement.kind == Statement::Kind::call;
            const size_t choices = statement.functions.size();
            const size_t function = statement.functions[choices == 1 ? 0 : decide(here, choices)];
            emit(statement.address,
                 is_direct ? std::vector<uint8_t>{0xe8, 0, 0, 0, 0}
                           : std::vector<uint8_t>{0xff, 0xd0},
                 path);
            run_function(function, mix(here, function));
            break;
        }
        }
    }

    const Program &program_;
    const Behaviour &behaviour_;
    const uint64_t seed_, base_;
    const bool is_second_;
    Random interrupts_;
    std::vector<Executed> steps_;
    // Counts the functions from the one that is recorded on.
    size_t depth_in_window_ = 0;
    bool is_after_gap_ = false;
};

// ---- Recordings ----

struct Side
{
    std::vector<std::vector<Executed>> threads;
    std::shared_ptr<Store> store;
};

Side make_side(const Program &program, const Behaviour &behaviour, uint64_t seed, bool is_second)
{
    using rxt::Capability;
    Random random{mix(seed, 5 + is_second)};
    rxt::Config config;
    config.architecture.isa = rxt::Isa::x86_64;
    for (const Capability capability : {Capability::instruction_bytes, Capability::exceptions,
                                        Capability::lifecycle, Capability::modules})
        config.capabilities |= uint64_t(capability);
    if (behaviour.has_calls)
        config.capabilities |= uint64_t(Capability::transitions);
    config.chunk_instructions = uint32_t(1 + random.below(random.below(2) ? 20 : 3000));
    const auto memory = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file(
        [&](Bytes bytes) { memory->insert(memory->end(), bytes.begin(), bytes.end()); }, config);
    rxt::LaneWriter lane(file, "", 1);
    const uint64_t base = 0x10000 * (1 + random.below(1000));

    Output process;
    process.varint(uint64_t(9));
    process.varint(uint64_t(1));
    lane.system_event(rxt::system_code::process, std::move(process));
    Output module;
    module.varint(uint64_t(1));
    for (const uint64_t value :
         {base, image_size, uint64_t(0), uint64_t(1), uint64_t(rxt::ImageFormat::elf), uint64_t(4)})
        module.varint(value);
    module.raw({reinterpret_cast<const uint8_t *>("same"), 4});
    module.varint(uint64_t(0));
    module.text(is_second ? "/other/program" : "/one/program");
    lane.system_event(rxt::system_code::loaded, std::move(module));

    Side side;
    const size_t threads = 1 + seed % 3;
    for (size_t thread = 0; thread < threads; ++thread)
        side.threads.push_back(ThreadRun(program, behaviour, mix(seed, thread), base, is_second)
                                   .run(thread % program.functions.size()));
    // They take turns, and begin in the same order.
    std::vector<size_t> positions(threads);
    size_t current = 0, turn = 0;
    uint64_t gaps = 0;
    for (size_t left = threads; left;)
    {
        size_t next = turn++;
        if (next >= threads)
            do
                next = random.below(threads);
            while (positions[next] == side.threads[next].size());
        if (side.threads[next].empty())
        {
            --left;
            continue;
        }
        if (next != current)
            lane.switch_to(next + 1);
        current = next;
        for (uint64_t count = turn <= threads ? 1 : 1 + random.below(40);
             count && positions[next] < side.threads[next].size(); --count)
        {
            Executed &step = side.threads[next][positions[next]++];
            if (step.after_gap)
            {
                lane.gap(3);
                ++gaps;
            }
            step.gaps = gaps;
            if (step.interrupts)
            {
                // Where the thread will go on.
                size_t source = positions[next];
                while (side.threads[next][source].is_handler)
                    ++source;
                Output payload;
                for (const uint64_t value :
                     {uint64_t(next + 1), uint64_t(1), uint64_t(11), uint64_t(0), uint64_t(0),
                      base + side.threads[next][source].address})
                    payload.varint(value);
                payload.text("");
                lane.system_event(rxt::system_code::exception, std::move(payload));
            }
            lane.instruction(
                lane.site(base + step.address, 64, {step.bytes.data(), step.bytes.size()}));
            if (step.resumes)
            {
                Output payload;
                payload.varint(uint64_t(next + 1));
                lane.system_event(rxt::system_code::resumed, std::move(payload));
            }
        }
        left -= positions[next] == side.threads[next].size();
    }
    lane.finish(rxt::EndReason::completed, "", 3 * gaps);
    file.finish();
    side.store = std::make_shared<Store>(memory, Bytes{memory->data(), memory->size()});
    return side;
}

// ---- Comparison ----

struct Score
{
    std::atomic<uint64_t> common{0}, same{0}, correct{0}, regions{0}, unmatched{0};
};

// Without a score, only little was tried, so that corresponding steps can be missing.
void compare_pair(const AlignedPair &pair, const std::array<Side, 2> &sides,
                  const Behaviour &behaviour, const std::string &title, Score *score)
{
    const std::array<size_t, 2> threads = {size_t(pair.strands[0].context - 1),
                                           size_t(pair.strands[1].context - 1)};
    // When nothing of a thread is recorded, others take its place.
    check(threads[0] == threads[1] || sides[1].threads[threads[0]].empty() ||
              sides[0].threads[threads[1]].empty() || behaviour.has_windows,
          title + "other threads correspond");
    const std::array<const std::vector<Executed> *, 2> steps = {&sides[0].threads[threads[0]],
                                                                &sides[1].threads[threads[1]]};
    std::array<uint64_t, 2> position = {0, 0};
    uint64_t same = 0;
    const AlignedRegion *last = nullptr;
    for (const AlignedRegion &region : pair.regions)
    {
        const std::string place = title + name_of(region.kind) + " region at " +
                                  std::to_string(position[0]) + " and " +
                                  std::to_string(position[1]) + ": ";
        const uint64_t sizes[2] = {region.parts[0].size(), region.parts[1].size()};
        for (size_t side = 0; side < 2; ++side)
        {
            check(region.parts[side].begin == position[side], place + "does not follow the last");
            position[side] = region.parts[side].end;
        }
        if (!check(position[0] <= steps[0]->size() && position[1] <= steps[1]->size(),
                   place + "is too long"))
            return;
        switch (region.kind)
        {
        case Relation::same:
            check(sizes[0] == sizes[1] && sizes[0], place + "has parts of other sizes");
            for (uint64_t at = 0; at < sizes[0]; ++at)
            {
                const Executed &one = (*steps[0])[region.parts[0].begin + at],
                               &other = (*steps[1])[region.parts[1].begin + at];
                if (!check(one.address == other.address, place + "has other instructions"))
                    return;
            }
            same += sizes[0];
            break;
        case Relation::added:
            check(!sizes[0] != !sizes[1], place + "is not only on one side");
            break;
        case Relation::changed:
            check(sizes[0] && sizes[1], place + "is only on one side");
            break;
        case Relation::interrupted:
            check(!sizes[0] != !sizes[1], place + "is not only on one side");
            for (size_t side = 0; side < 2; ++side)
                for (uint64_t at = region.parts[side].begin; at < region.parts[side].end; ++at)
                    if (!check((*steps[side])[at].is_handler, place + "has more than a handler"))
                        break;
            break;
        case Relation::unmatched:
            if (score)
                score->unmatched += sizes[0] + sizes[1];
            break;
        }
        check(!last || last->kind != region.kind || region.kind == Relation::interrupted,
              place + "should be a part of the last one");
        last = &region;
    }
    check(position[0] == steps[0]->size() && position[1] == steps[1]->size(),
          title + "regions do not have all instructions");
    check(same == pair.same(), title + "the sum is wrong");

    // The first difference is where the first step differs.
    size_t first = 0;
    while (first < std::min(steps[0]->size(), steps[1]->size()) &&
           (*steps[0])[first].address == (*steps[1])[first].address)
        ++first;
    const bool is_equal = first == steps[0]->size() && first == steps[1]->size();
    check(first ? !pair.regions.empty() && pair.regions[0].kind == Relation::same &&
                      pair.regions[0].parts[0].size() == first
                : pair.regions.empty() || pair.regions[0].kind != Relation::same,
          title + "the first difference is at " + std::to_string(first));
    if (is_equal)
        check(pair.regions.size() == (first ? 1 : 0) && pair.divergence() == pair.regions.end(),
              title + "equal executions differ");

    for (size_t side = 0; side < 2; ++side)
        for (uint64_t at = 0; at < steps[side]->size(); at += 1 + at / 7)
        {
            const std::optional<uint64_t> other = pair.find_other(side, at);
            if (other)
                check((*steps[side])[at].address == (*steps[1 - side])[*other].address &&
                          pair.find_other(1 - side, *other) == at,
                      title + "the counterpart of " + std::to_string(at) + " is wrong");
        }
    if (!score)
        return;
    score->regions += pair.regions.size();
    score->same += same;
    std::map<uint64_t, uint64_t> identities;
    for (size_t at = 0; at < steps[0]->size(); ++at)
        identities.emplace((*steps[0])[at].identity, at);
    for (size_t at = 0; at < steps[1]->size(); ++at)
        if (const auto known = identities.find((*steps[1])[at].identity); known != identities.end())
        {
            ++score->common;
            score->correct += pair.find_other(1, at) == known->second;
        }
    // Without other decisions, only handlers can differ. The end is not the same then,
    // because the length is limited.
    if (!behaviour.change_rate && behaviour.has_calls && !behaviour.has_windows)
        for (const AlignedRegion &region : pair.regions)
        {
            bool is_handler = true;
            for (size_t side = 0; side < 2; ++side)
                for (uint64_t at = region.parts[side].begin; at < region.parts[side].end; ++at)
                    is_handler &= (*steps[side])[at].is_handler;
            check(region.kind == Relation::same || is_handler ||
                      region.parts[0].end == steps[0]->size() ||
                      region.parts[1].end == steps[1]->size(),
                  title + "more than handlers differ");
        }
}

// What happened on a side, counted from its steps.
struct Counts
{
    struct Jumps
    {
        uint64_t taken = 0, passed = 0;
    };
    // By address, and by the addresses of the call and the function.
    std::map<uint64_t, uint64_t> executions, functions;
    std::map<uint64_t, Jumps> jumps;
    std::map<std::pair<uint64_t, uint64_t>, uint64_t> calls;

    explicit Counts(const Side &side)
    {
        for (const std::vector<Executed> &steps : side.threads)
            for (size_t at = 0; at < steps.size(); ++at)
            {
                const Executed &step = steps[at];
                ++executions[step.address];
                functions[handler_begin] += step.interrupts;
                if (!step.is_handler)
                    add(steps, at);
            }
        if (!functions[handler_begin])
            functions.erase(handler_begin);
    }

  private:
    void add(const std::vector<Executed> &steps, size_t at)
    {
        const Executed &step = steps[at];
        const uint8_t code = step.bytes.front();
        size_t next = at + 1;
        while (next < steps.size() && steps[next].is_handler)
            ++next;
        // An interruption tells where the thread would have gone on.
        if (next == steps.size() || steps[at + 1].gaps != step.gaps)
            return;
        const uint64_t target = steps[next].address;
        if (code == 0x74)
            ++(target == step.address + 2 ? jumps[step.address].passed : jumps[step.address].taken);
        if ((code == 0xe8 || code == 0xff) && steps[next].gaps == step.gaps)
        {
            ++calls[{step.address, target}];
            ++functions[target];
        }
    }
};

template <class Key>
bool has_counts(const std::array<SideCount, 2> &sides,
                const std::array<std::map<Key, uint64_t>, 2> &wanted, const Key &key)
{
    for (size_t side = 0; side < 2; ++side)
    {
        const auto known = wanted[side].find(key);
        const uint64_t count = known == wanted[side].end() ? 0 : known->second;
        if (sides[side].count != count || sides[side].least != count || sides[side].most != count ||
            sides[side].parts != (count ? 1 : 0))
            return false;
    }
    const uint64_t one = sides[0].count, other = sides[1].count;
    return find_change(sides) == (one == other  ? Change::same
                                  : !other      ? Change::only_a
                                  : !one        ? Change::only_b
                                  : one < other ? Change::more
                                                : Change::less);
}
template <class Key> size_t count_keys(const std::array<std::map<Key, uint64_t>, 2> &maps)
{
    std::set<Key> keys;
    for (const auto &map : maps)
        for (const auto &entry : map)
            keys.insert(entry.first);
    return keys.size();
}

void compare_counts(const std::array<Side, 2> &sides, const Behaviour &behaviour,
                    const std::string &title)
{
    const Comparison comparison({{sides[0].store.get(), nullptr}, {sides[1].store.get(), nullptr}},
                                {{{{0, {}}}, {{1, {}}}}}, false);
    const std::array<Counts, 2> counts = {Counts(sides[0]), Counts(sides[1])};
    for (size_t side = 0; side < 2; ++side)
    {
        bool has_gap = false;
        for (const std::vector<Executed> &steps : sides[side].threads)
            for (const Executed &step : steps)
                has_gap |= step.after_gap;
        check(comparison.is_complete()[side] == !has_gap &&
                  comparison.instructions()[side] == sides[side].store->events(),
              title + "wrong facts of a side");
    }
    const std::array<std::map<uint64_t, uint64_t>, 2> executions = {counts[0].executions,
                                                                    counts[1].executions};
    check(comparison.code().size() == count_keys(executions), title + "wrong number of places");
    for (const ComparedCode &code : comparison.code())
    {
        const std::string place = title + "code at " + std::to_string(code.address.address);
        check(code.address.image == 0 && has_counts(code.sides, executions, code.address.address),
              place + " has wrong counts");
        for (size_t side = 0; side < 2; ++side)
        {
            const ComparedCode::Outcomes &outcomes = code.outcomes[side];
            const auto known = counts[side].jumps.find(code.address.address);
            const Counts::Jumps jumps = known == counts[side].jumps.end() || !behaviour.has_calls
                                            ? Counts::Jumps()
                                            : known->second;
            check(outcomes.taken == jumps.taken && outcomes.passed == jumps.passed,
                  place + " has wrong jumps");
        }
    }
    if (!behaviour.has_calls)
    {
        bool is_refused = false;
        try
        {
            comparison.calls();
        }
        catch (const UnavailableError &)
        {
            is_refused = true;
        }
        check(is_refused, title + "calls without successors");
        return;
    }
    const std::array<std::map<std::pair<uint64_t, uint64_t>, uint64_t>, 2> calls = {
        counts[0].calls, counts[1].calls};
    check(comparison.calls().calls.size() == count_keys(calls), title + "wrong number of calls");
    for (const ComparedCall &call : comparison.calls().calls)
    {
        const std::pair key(call.site.address, call.target.address);
        check(has_counts(call.sides, calls, key),
              title + "wrong calls at " + std::to_string(call.site.address));
        for (size_t side = 0; side < 2; ++side)
        {
            uint64_t all = 0;
            for (const auto &[other, count] : calls[side])
                all += other.first == key.first ? count : 0;
            check(call.all[side] == all, title + "wrong sum of calls");
        }
    }
    const std::array<std::map<uint64_t, uint64_t>, 2> functions = {counts[0].functions,
                                                                   counts[1].functions};
    check(comparison.functions().size() == count_keys(functions),
          title + "wrong number of functions");
    for (const ComparedFunction &function : comparison.functions())
        check(has_counts(function.sides, functions, function.address.address),
              title + "wrong function at " + std::to_string(function.address.address));
}

// Both sides together against the second one.
void compare_groups(const std::array<Side, 2> &sides, const std::string &title)
{
    const std::array<Counts, 2> counts = {Counts(sides[0]), Counts(sides[1])};
    const Comparison comparison({{sides[0].store.get(), nullptr}, {sides[1].store.get(), nullptr}},
                                {{{{0, {}}, {1, {}}}, {{1, {}}}}}, false);
    check(!comparison.is_alignable(), title + "a group is aligned");
    for (const ComparedCode &code : comparison.code())
    {
        std::array<uint64_t, 2> wanted;
        for (size_t side = 0; side < 2; ++side)
        {
            const auto known = counts[side].executions.find(code.address.address);
            wanted[side] = known == counts[side].executions.end() ? 0 : known->second;
        }
        const SideCount &group = code.sides[0];
        check(
            group.count == wanted[0] + wanted[1] && group.least == std::min(wanted[0], wanted[1]) &&
                group.most == std::max(wanted[0], wanted[1]) &&
                group.parts == uint32_t(!!wanted[0] + !!wanted[1]) &&
                group.part == (wanted[0] ? 0u : 1u) &&
                find_change(code.sides) == (wanted[0] == wanted[1] ? Change::same : Change::varies),
            title + "wrong counts of a group at " + std::to_string(code.address.address));
    }
}

void test_random(const Behaviour &behaviour, uint64_t seed, Score &score)
{
    const std::string title = behaviour.name() + ", seed " + std::to_string(seed) + ": ";
    const Program program(seed);
    std::array<Side, 2> sides = {make_side(program, behaviour, seed, false),
                                 make_side(program, behaviour, seed, true)};
    const CommonPlaces places({{sides[0].store.get(), nullptr}, {sides[1].store.get(), nullptr}},
                              false);
    check(places.images().list().size() == 1 && places.images().list()[0].match == Match::identity,
          title + "the images are not the same");
    const Alignment alignment = align(places, {ComparedPart{0, {}}, ComparedPart{1, {}}});
    const auto count = [](const Side &side)
    {
        return size_t(std::count_if(side.threads.begin(), side.threads.end(),
                                    [](const auto &steps) { return !steps.empty(); }));
    };
    check(alignment.pairs.size() + alignment.unpaired[0].size() == count(sides[0]) &&
              alignment.pairs.size() + alignment.unpaired[1].size() == count(sides[1]),
          title + "threads are missing");
    for (const AlignedPair &pair : alignment.pairs)
        compare_pair(pair, sides, behaviour, title, &score);
    // The effort is limited. Nothing may be wrong then.
    AlignmentLimits limits;
    limits.edits = uint32_t(seed % 5);
    limits.reach = seed % 7;
    limits.work = seed % 300;
    limits.regions = 1 + seed % 20;
    for (const AlignedPair &pair :
         align(places, {ComparedPart{0, {}}, ComparedPart{1, {}}}, limits).pairs)
        compare_pair(pair, sides, behaviour, title + "limited: ", nullptr);
    compare_counts(sides, behaviour, title);
    compare_groups(sides, title);
}

void test_programs(uint64_t first, uint64_t count)
{
    std::vector<Behaviour> behaviours;
    for (const uint64_t rate : {0, 300, 30, 4})
        for (const bool has_handlers : {false, true})
            for (const bool has_windows : {false, true})
                for (const bool has_calls : {true, false})
                    behaviours.push_back({rate, has_handlers, has_windows, has_calls});
    std::vector<Score> scores(behaviours.size());
    for_each_parallel(behaviours.size() * count,
                      [&](size_t number)
                      {
                          const size_t behaviour = number % behaviours.size();
                          test_random(behaviours[behaviour], first + number / behaviours.size(),
                                      scores[behaviour]);
                      });
    for (size_t number = 0; number < behaviours.size(); ++number)
    {
        const Behaviour &behaviour = behaviours[number];
        const Score &score = scores[number];
        const double same = 100.0 * double(score.same) / double(score.common),
                     correct = 100.0 * double(score.correct) / double(score.common);
        std::printf("%-45s common %8llu  same %5.1f %%  correct %5.1f %%  unmatched %7llu  "
                    "regions %6llu\n",
                    behaviour.name().c_str(), (unsigned long long)score.common, same, correct,
                    (unsigned long long)score.unmatched, (unsigned long long)score.regions);
        if (count < 20 || (behaviour.change_rate && behaviour.change_rate < 30))
            continue;
        // Nothing tells which rounds of a loop are the same, and which of several windows
        // with the same function. With the calls, few others are mixed up.
        const double wanted = !behaviour.has_calls         ? 60
                              : !behaviour.change_rate     ? 99.99
                              : behaviour.has_windows      ? (behaviour.change_rate > 30 ? 90 : 75)
                              : behaviour.change_rate > 30 ? 99
                                                           : 95;
        check(correct >= wanted, behaviour.name() + ": too few steps have a counterpart");
    }
}

// ---- Images ----

struct Loaded
{
    uint64_t base = 0;
    std::string path, identity;
    // A digest with this byte, or none.
    std::optional<uint8_t> digest;
};
using Code = std::vector<std::pair<uint64_t, std::vector<uint8_t>>>;

std::shared_ptr<Store> record(const std::vector<Loaded> &images, const Code &code,
                              rxt::EndReason reason = rxt::EndReason::completed)
{
    using rxt::Capability;
    rxt::Config config;
    config.architecture.isa = rxt::Isa::x86_64;
    for (const Capability capability : {Capability::instruction_bytes, Capability::lifecycle,
                                        Capability::modules, Capability::transitions})
        config.capabilities |= uint64_t(capability);
    const auto memory = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file(
        [&](Bytes bytes) { memory->insert(memory->end(), bytes.begin(), bytes.end()); }, config);
    rxt::LaneWriter lane(file, "", 1);
    Output process;
    process.varint(uint64_t(9));
    process.varint(uint64_t(1));
    lane.system_event(rxt::system_code::process, std::move(process));
    for (size_t number = 0; number < images.size(); ++number)
    {
        const Loaded &image = images[number];
        Output module;
        for (const uint64_t value :
             {uint64_t(number + 1), image.base, uint64_t(0x1000), uint64_t(0), uint64_t(!number),
              uint64_t(rxt::ImageFormat::elf), uint64_t(image.identity.size())})
            module.varint(value);
        module.raw({image.identity.data(), image.identity.size()});
        const std::vector<uint8_t> digest(image.digest ? sizeof(Digest) : 0,
                                          image.digest.value_or(0));
        module.varint(uint64_t(digest.size()));
        module.raw({digest.data(), digest.size()});
        module.text(image.path);
        lane.system_event(rxt::system_code::loaded, std::move(module));
    }
    for (const auto &[address, bytes] : code)
        lane.instruction(lane.site(address, 64, {bytes.data(), bytes.size()}));
    lane.finish(reason, "", 0);
    file.finish();
    return std::make_shared<Store>(memory, Bytes{memory->data(), memory->size()});
}

void test_images()
{
    const Code first = {{0x10010, {0x90}}}, second = {{0x50010, {0x90}}};
    const auto count = [&](const Loaded &one, const Loaded &other, bool by_name)
    {
        const std::array<std::shared_ptr<Store>, 2> stores = {record({one}, first),
                                                              record({other}, second)};
        const CommonPlaces places({{stores[0].get(), nullptr}, {stores[1].get(), nullptr}},
                                  by_name);
        const std::vector<CommonImages::Image> &images = places.images().list();
        const std::array<PlaceCount, 2> counts = {count_places(places, {0, {}}).front(),
                                                  count_places(places, {1, {}}).front()};
        check((counts[0].place == counts[1].place) == (images.size() == 1),
              "the place of an instruction does not follow its image");
        return images.size() == 1 ? name_of(images[0].match) : "";
    };
    const std::string id = "build id", other = "other id";
    check(count({0x10000, "/a/tool", id, {}}, {0x50000, "/b/copy", id, {}}, false) ==
              std::string("identity"),
          "images with one identity are not the same");
    check(count({0x10000, "/a/tool", "", 3}, {0x50000, "/b/copy", "", 3}, false) ==
              std::string("digest"),
          "images with one digest are not the same");
    check(count({0x10000, "/a/tool", id, 3}, {0x50000, "/a/tool", other, 4}, false) ==
              std::string(),
          "images are the same because of their name");
    check(count({0x10000, "/a/tool", id, 3}, {0x50000, "/b/tool", other, 4}, true) ==
              std::string("name"),
          "images with one name are not the same");
    check(count({0x10000, "/a/tool", id, 3}, {0x50000, "/b/copy", other, 4}, true) == std::string(),
          "images are the same for no reason");
}

void test_code()
{
    // Each has the address 0x20 of its image as an operand, and a number.
    const auto code = [](uint64_t base, uint8_t number, uint64_t target)
    {
        std::vector<uint8_t> load{0x48, 0xb8};
        for (int byte = 0; byte < 8; ++byte)
            load.push_back(uint8_t((base + target) >> (8 * byte)));
        return Code{{base + 0x10, load}, {base + 0x1a, {0xb0, number}}, {base + 0x1c, {0x90}}};
    };
    const auto compare = [&](const Code &one, const Code &other, rxt::EndReason reason)
    {
        const std::array<std::shared_ptr<Store>, 2> stores = {
            record({{0x7f0000010000, "tool", "id", {}}}, one),
            record({{0x7f0000430000, "tool", "id", {}}}, other, reason)};
        const Comparison comparison({{stores[0].get(), nullptr}, {stores[1].get(), nullptr}},
                                    {{{{0, {}}}, {{1, {}}}}}, false);
        std::string changes;
        for (const ComparedCode &entry : comparison.code())
            changes += std::string(name_of(find_change(entry.sides))) + ' ';
        return changes + (comparison.is_complete()[0] ? "complete " : "cut ") +
               (comparison.is_complete()[1] ? "complete" : "cut");
    };
    constexpr uint64_t base = 0x7f0000010000, other = 0x7f0000430000;
    const rxt::EndReason end = rxt::EndReason::guest_exit;
    check(compare(code(base, 1, 0x20), code(other, 1, 0x20), end) ==
              "same same same complete complete",
          "code with addresses of its image differs");
    check(compare(code(base, 1, 0x20), code(other, 1, 0x28), end) ==
              "only-a only-b same same complete complete",
          "another address in an instruction is not seen");
    check(compare(code(base, 1, 0x20), code(other, 2, 0x20), rxt::EndReason::instruction_limit) ==
              "same only-a only-b same complete cut",
          "another number in an instruction is not seen");
}
} // namespace

// Other seeds: trace_comparison_tests [FIRST COUNT]
int main(int argc, char **argv)
{
    test_images();
    test_code();
    if (argc == 3)
        test_programs(std::stoull(argv[1]), std::stoull(argv[2]));
    else
        test_programs(1, 40);
    return failures ? 1 : 0;
}
