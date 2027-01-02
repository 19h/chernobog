// Functions with values for some of their inputs, and the recorded calls that had these values.
// What an input had in each call comes from the registers and the accesses in the recording. The
// arguments are the directories with the functions and with the recordings of pair.c.
#include "symbolic/code/fixed.hpp"
#include "symbolic/recordings/view_labels.hpp"
#include "symbolic_pair.hpp"
#include "trace/state.hpp"

#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace symbolic_tests;

namespace
{
struct Source
{
    Source(std::string title, std::vector<Code> all, std::vector<PairRecording> files,
           const Program &its_program)
        : name(std::move(title)), functions(std::move(all)), recordings(std::move(files)),
          program(its_program)
    {
        std::vector<const Code *> pointers;
        for (const Code &function : functions)
            pointers.push_back(&function);
        for (const PairRecording &each : recordings)
            calls.push_back(std::make_unique<RecordedCalls>(*each.store, *each.mapping, pointers));
    }

    FunctionCheck run(const Code &code, size_t recording, size_t function,
                      const FunctionCheckOptions &options = {}) const
    {
        return check_function(describe(code), *calls[recording], function, options);
    }

    std::string name;
    std::vector<Code> functions;
    std::vector<PairRecording> recordings;
    Program program;
    std::vector<std::unique_ptr<RecordedCalls>> calls;
};

Code fix(Code code, Fixed::Kind kind, const Place &place, uint64_t address, const Number &value)
{
    Fixed fixed;
    fixed.kind = kind;
    fixed.place = place;
    fixed.address = address;
    fixed.value.number = value;
    fix_value(code, fixed);
    return code;
}

// What the recorded calls of a function had in an input. Each call has one value.
struct RecordedInput
{
    Fixed::Kind kind = Fixed::Kind::place;
    Place place;
    uint64_t address = 0;
    std::vector<Number> values;
    // Whether all accesses of the call itself show the value.
    std::vector<bool> is_always;
};

// Registers, and memory of the program that each call reads before anybody else can change it.
class InputList
{
  public:
    InputList(const Source &source, size_t recording, size_t function)
        : code_(source.functions[function]), program_(source.program),
          instructions_(list_instructions(code_))
    {
        const RecordedCalls &calls = *source.calls[recording];
        for (uint64_t event : calls.list(function))
            runs_.push_back(calls.read(function, event, 4000));
        const RegisterLinks links =
            find_register_links(calls.store().recording().config().architecture, code_);
        for (const char *name : {"edi", "esi", "rdi", "rdx", "rsi[1,2]"})
        {
            RecordedInput &input = inputs.emplace_back();
            input.place = find_place(code_, name);
            for (const RecordedRun &run : runs_)
                input.values.push_back(read_registers(links, run.start, code_.register_bytes)
                                           .read(input.place)
                                           .value());
            input.is_always.resize(runs_.size(), true);
        }
        std::map<std::pair<uint64_t, uint32_t>, RecordedInput> places;
        for (size_t number = 0; number < runs_.size(); ++number)
            add_memory(number, places);
        for (auto &[place, input] : places)
            if (input.values.size() == runs_.size())
            {
                input.kind = Fixed::Kind::memory;
                input.address = place.first;
                inputs.push_back(input);
                input.kind = Fixed::Kind::constant;
                inputs.push_back(input);
            }
    }

    std::vector<RecordedInput> inputs;

  private:
    void add_memory(size_t number,
                    std::map<std::pair<uint64_t, uint32_t>, RecordedInput> &places) const
    {
        const RecordedRun &run = runs_[number];
        size_t end = 0;
        for (const RecordedRun::Instruction &each : run.instructions)
        {
            if (instructions_.at(each.address).changes_memory)
                break;
            end = each.accesses;
        }
        const auto read = [&](const RecordedRun::Access &access)
        { return Number::from_bytes(run.bytes.data() + access.bytes.value(), access.size); };
        for (size_t at = 0; at < end; ++at)
        {
            const RecordedRun::Access &access = run.accesses[at];
            const uint64_t address = access.address - run.distance;
            const auto overlaps = [&](const RecordedRun::Access &other)
            {
                return other.address < access.address + access.size &&
                       access.address < other.address + other.size;
            };
            if (access.is_write || !access.bytes || access.size > 8 ||
                address - program_.base >= program_.size || code_.find_constant(address, 1) ||
                std::any_of(run.accesses.begin(), run.accesses.begin() + ptrdiff_t(at), overlaps))
                continue;
            RecordedInput &input = places[{address, access.size}];
            // One of the calls before this one has not read it.
            if (input.values.size() != number)
                continue;
            input.values.push_back(read(access));
            input.is_always.push_back(std::all_of(run.accesses.begin(), run.accesses.end(),
                                                  [&](const RecordedRun::Access &each)
                                                  {
                                                      return !overlaps(each) ||
                                                             (each.address == access.address &&
                                                              each.size == access.size &&
                                                              read(each) == read(access));
                                                  }));
        }
    }

    const Code &code_;
    const Program &program_;
    const std::unordered_map<uint64_t, InstructionCalls> instructions_;
    std::vector<RecordedRun> runs_;
};

struct Counts
{
    size_t registers = 0, memory = 0, constant = 0, changed = 0, later = 0, divided = 0, labels = 0;
};

void check_right(const FunctionCheck &found, const std::string &name)
{
    for (const FunctionProblem &problem : found.problems)
        check(false, name + ": " + problem.place + ": " + problem.recorded + ", not " +
                         problem.calculated + ", after event " + std::to_string(problem.event));
    for (const auto &[what, event] : found.refuted)
        check(false, name + ": " + what + " does not hold at event " + std::to_string(event));
}

// Only the calls that had the value count, and each call counts with its own value.
void test_input(const Source &source, size_t recording, size_t function, const RecordedInput &input,
                const FunctionCheck &plain, const std::string &title, Counts &counts)
{
    const bool is_constant = input.kind == Fixed::Kind::constant;
    const std::string name =
        title +
        (input.kind == Fixed::Kind::place ? ", register " + std::to_string(input.place.offset)
                                          : ", address " + std::to_string(input.address)) +
        (is_constant ? ", all the time" : "");
    const std::vector<uint64_t> &all = source.calls[recording]->list(function);
    const auto run = [&](const Number &value, const FunctionCheckOptions &options = {})
    {
        return source.run(
            fix(source.functions[function], input.kind, input.place, input.address, value),
            recording, function, options);
    };
    std::vector<Number> values;
    for (const Number &value : input.values)
        if (std::find(values.begin(), values.end(), value) == values.end())
            values.push_back(value);
    counts.divided += values.size() > 1;
    FunctionCheckOptions options;
    options.most_calls = 1000;
    uint64_t instructions = 0, complete = 0, calls = 0;
    for (const Number &value : values)
    {
        uint64_t count = 0;
        std::optional<uint64_t> first;
        for (size_t call = 0; call < all.size(); ++call)
        {
            if (input.values[call] != value || (is_constant && !input.is_always[call]))
                continue;
            ++count;
            first = first.value_or(all[call]);
        }
        const FunctionCheck found = run(value, options);
        check_right(found, name);
        check(
            found.calls == count && found.followed == count &&
                found.calls_with_others == all.size() - count && found.calls_without_values == 0 &&
                found.has_all_calls && (count == 0 || found.first == first),
            name + ": " + std::to_string(found.calls) + " calls, and not " + std::to_string(count));
        calls += found.calls;
        instructions += found.instructions;
        complete += found.complete;
    }
    check(is_constant || (calls == plain.calls && instructions == plain.instructions &&
                          complete == plain.complete),
          name + ": calls are missing");
    const FunctionCheck none = run(Number(values.at(0).bits(), 0x5a5a5a5a5a5a5a5a), options);
    check(none.calls == 0 && none.followed == 0 && none.instructions == 0 &&
              none.calls_with_others == all.size(),
          name + ": calls have a value that nobody has used");

    // Nobody looks at more than two calls.
    options.most_tried_calls = 2;
    const FunctionCheck some = run(values[0], options);
    check(some.has_all_calls == (all.size() <= 2) &&
              some.calls + some.calls_with_others == std::min<size_t>(all.size(), 2),
          name + ": it has looked at more than two calls");
    // And it follows only one of them.
    options = {};
    options.most_calls = 1;
    options.most_more_calls = 0;
    const FunctionCheck one = run(values[0], options);
    check(one.followed <= 1 &&
              one.calls + one.calls_with_others + one.calls_without_values == all.size(),
          name + ": it follows more than one call");
}

// A call that sees another value later, or writes one, does not have the same one all the time.
void test_changed(const Source &source, size_t recording, size_t function, const std::string &name,
                  Counts &counts)
{
    const Code &code = source.functions[function];
    const RecordedCalls &calls = *source.calls[recording];
    const std::vector<uint64_t> &all = calls.list(function);
    // For each place that a call uses, what it sees there first, and how many others do not.
    std::map<std::pair<uint64_t, uint32_t>, Number> places;
    std::vector<RecordedRun> runs;
    for (uint64_t event : all)
    {
        const RecordedRun &run = runs.emplace_back(calls.read(function, event, 4000));
        for (const RecordedRun::Access &access : run.accesses)
            if (const uint64_t address = access.address - run.distance;
                address - source.program.base < source.program.size && access.bytes &&
                access.size <= 8 && !code.find_constant(address, 1))
                places.emplace(std::pair(address, access.size),
                               Number::from_bytes(run.bytes.data() + *access.bytes, access.size));
    }
    for (const auto &[place, value] : places)
    {
        uint64_t count = 0;
        for (const RecordedRun &run : runs)
            count += std::any_of(run.accesses.begin(), run.accesses.end(),
                                 [&, address = place.first, size = place.second,
                                  &number = value](const RecordedRun::Access &access)
                                 {
                                     return access.address - run.distance == address &&
                                            access.size == size && access.bytes &&
                                            Number::from_bytes(run.bytes.data() + *access.bytes,
                                                               size) != number;
                                 });
        const FunctionCheck found = source.run(
            fix(code, Fixed::Kind::constant, {}, place.first, value), recording, function);
        check_right(found, name);
        check(found.calls_with_others >= count,
              name + ", address " + std::to_string(place.first) + ": a call changes the value, " +
                  std::to_string(found.calls_with_others) + " and not " + std::to_string(count));
        counts.changed += count;
    }
}

// What memory had when a call began, or nothing when the recording does not tell.
std::optional<Number> read_before(const trace::StateReader &state, uint64_t event, uint64_t address,
                                  uint32_t size)
{
    std::vector<uint8_t> bytes;
    for (const trace::MemoryPart &part :
         state.memory(event, trace::Moment::before, address, size).parts)
        if (part.is_certain && part.address == address + bytes.size())
            bytes.insert(bytes.end(), part.bytes.begin(), part.bytes.end());
    return bytes.size() == size ? std::optional(Number::from_bytes(bytes.data(), size))
                                : std::nullopt;
}

// A function reads what one that it has called left there. That was not there at the start.
void test_later(const Source &source, size_t recording, size_t function, const std::string &name,
                Counts &counts)
{
    const Code &code = source.functions[function];
    const RecordedCalls &calls = *source.calls[recording];
    const trace::StateReader state(*source.recordings[recording].store);
    std::set<std::pair<uint64_t, uint32_t>> seen;
    for (uint64_t event : calls.list(function))
    {
        const RecordedRun run = calls.read(function, event, 4000);
        // Those that the call itself has used already.
        std::set<uint64_t> used;
        for (const RecordedRun::Access &access : run.accesses)
        {
            bool is_first = true;
            for (uint32_t at = 0; at < access.size; ++at)
                is_first &= used.insert(access.address + at).second;
            const uint64_t address = access.address - run.distance;
            if (!is_first || address - source.program.base >= source.program.size ||
                access.is_write || !access.bytes || access.size > 8 ||
                code.find_constant(address, 1))
                continue;
            const std::optional<Number> before =
                read_before(state, run.instructions.at(0).event, access.address, access.size);
            if (!before ||
                *before == Number::from_bytes(run.bytes.data() + *access.bytes, access.size) ||
                !seen.emplace(address, access.size).second)
                continue;
            ++counts.later;
            FunctionCheckOptions options;
            options.most_calls = 1000;
            const FunctionCheck found = source.run(
                fix(code, Fixed::Kind::memory, {}, address, *before), recording, function, options);
            check_right(found, name);
            // The calls that began with this value, and those with another one.
            size_t same = 0, others = 0;
            for (uint64_t each : calls.list(function))
                if (const std::optional<Number> value =
                        read_before(state, calls.read(function, each, 1).instructions.at(0).event,
                                    access.address, access.size))
                    ++(*value == *before ? same : others);
            check(found.calls == same && found.calls_with_others == others,
                  name + ", address " + std::to_string(address) + ": " +
                      std::to_string(found.calls) + " calls began with this value, and " +
                      std::to_string(found.calls_with_others) + " with another one, not " +
                      std::to_string(same) + " and " + std::to_string(others));
        }
    }
}

trace::NumberedRecording load(const PairRecording &recording, uint32_t number)
{
    return {number, std::make_shared<const trace::LoadedRecording>(trace::LoadedRecording{
                        {}, {recording.store, {}, {}, {}}, {}, *recording.mapping})};
}

// The labels of a view are those of the calls with its values.
void test_labels(const Source &source, size_t recording, size_t function, const Code &code,
                 const std::string &name, Counts &counts)
{
    const FunctionCheckOptions check_options;
    ViewLabelOptions options;
    options.search.most = std::chrono::minutes(1);
    options.search.most_questions = 5;
    options.search.most_steps = 100;
    View view = make_view(code, {});
    std::vector<ViewLabels> found;
    label_view({load(source.recordings[recording], 9)},
               options)(view, Deadline(), [&](ViewLabels labels) { found.push_back(labels); });
    using Stage = ViewLabels::Stage;
    if (!check(found.size() == 2 && found[0].stage == Stage::followed &&
                   found[1].stage == Stage::searched,
               name + ": the labels come in another order"))
        return;
    const RecordedCalls calls(*source.recordings[recording].store,
                              *source.recordings[recording].mapping, {view.description.code.get()});
    FunctionCheckOptions same = check_options;
    same.results = list_results(view.outline);
    const FunctionCheck followed = check_function(view.description, calls, 0, same);
    for (const ViewLabels &labels : found)
    {
        const ComparedRecording &compared = labels.recordings.at(0);
        check(compared.problem.empty() && compared.refuted.empty() && compared.check &&
                  compared.check->calls == followed.calls,
              name + ": another comparison " + compared.problem);
        const Labelled &start = labels.labels.start;
        check(followed.calls == 0
                  ? start.label == Label::proved && !start.is_uncertain
                  : start.label == Label::recorded && start.is_exact &&
                        start.count == followed.calls && start.event == followed.first,
              name + ": another label at the start");
        for (const auto &[way, entry] : labels.labels.ways)
        {
            const auto seen = followed.ways.find(way);
            check((entry.label == Label::recorded) == (seen != followed.ways.end()) &&
                      (entry.label != Label::recorded || entry.count == seen->second.count),
                  name + ": another label for a way");
            counts.labels += entry.label == Label::recorded;
        }
    }
    check(function < source.functions.size(), name);
}

void test_source(const Source &source, Counts &counts)
{
    for (size_t function = 0; function < source.functions.size(); ++function)
        for (size_t recording = 0; recording < source.recordings.size(); ++recording)
        {
            const Code &code = source.functions[function];
            const std::vector<uint64_t> &all = source.calls[recording]->list(function);
            if (all.empty())
                continue;
            const std::string name =
                source.name + " " + code.name + ", recording " + std::to_string(recording);
            FunctionCheckOptions options;
            options.most_calls = 1000;
            const FunctionCheck plain = source.run(code, recording, function, options);
            check(plain.calls == all.size() && plain.calls_with_others == 0 &&
                      plain.calls_without_values == 0 && plain.has_all_calls,
                  name + ": calls are missing without a value");
            const InputList list(source, recording, function);
            for (const RecordedInput &input : list.inputs)
            {
                ++(input.kind == Fixed::Kind::place    ? counts.registers
                   : input.kind == Fixed::Kind::memory ? counts.memory
                                                       : counts.constant);
                test_input(source, recording, function, input, plain, name, counts);
            }
            test_changed(source, recording, function, name, counts);
            test_later(source, recording, function, name, counts);
            const Number first = list.inputs[0].values[0];
            const Place place = list.inputs[0].place;
            for (const Number &value : {first, Number(32, 0x5a5a5a5a)})
                test_labels(source, recording, function,
                            fix(code, Fixed::Kind::place, place, 0, value), name, counts);
            // The recording does not have this place.
            const FunctionCheck unseen = source.run(
                fix(code, Fixed::Kind::memory, {}, 0x10000, Number(32, 0)), recording, function);
            check(unseen.calls == 0 && unseen.followed == 0 && unseen.calls_with_others == 0 &&
                      unseen.calls_without_values == all.size(),
                  name + ": calls with a value that is not in the recording");
        }
}

// Somebody can write the name of a register in several ways.
void test_places(const Code &code)
{
    const auto whole = [&](const std::string &name)
    {
        for (const Register &each : code.registers)
            if (each.name == name)
                return each.place;
        throw std::runtime_error("no register " + name);
    };
    const Place rdi = whole("rdi"), rax = whole("rax");
    const std::vector<std::pair<std::string, Place>> all{{"rdi", rdi},
                                                         {"EDI", {rdi.offset, 4}},
                                                         {"rdi[0,4]", {rdi.offset, 4}},
                                                         {"rdi[3,2]", {rdi.offset + 3, 2}},
                                                         {"ah", {rax.offset + 1, 1}},
                                                         {"ax", {rax.offset, 2}}};
    for (const auto &[name, place] : all)
        check(find_place(code, name) == place, "another place for " + name);
    for (const char *name : {"", "nothing", "rdi[0,9]", "rdi[8,1]", "cf", "w0"})
        try
        {
            find_place(code, name);
            check(false, std::string("there is a register \"") + name + "\"");
        }
        catch (const std::invalid_argument &)
        {
        }
}

std::vector<Code> read_all_functions(const std::filesystem::path &directory)
{
    std::set<std::string> names;
    for (const auto &entry : std::filesystem::directory_iterator(directory))
        if (entry.path().extension() == ".code")
            names.insert(entry.path().stem().string());
    std::vector<Code> functions;
    for (const std::string &name : names)
        functions.push_back(read_function(directory, name));
    return functions;
}

// The functions of samples.c, as they were compiled.
Source open_samples(const std::filesystem::path &directory, const std::string &build,
                    const std::string &digest, uint64_t size)
{
    const Program program{"samples-" + build, digest, size};
    return Source(program.name, read_all_functions(directory / build),
                  open_recordings(directory, {build + "-a.rxt", build + "-b.rxt"}, program),
                  program);
}

// Those of inputs.c.
Source open_inputs(const std::filesystem::path &directory)
{
    const Program program{
        "inputs", "a22419055d78233a5f7128516468e92533ef3fc669ebc4c4274fe8693a2c41d1", 0x22cc};
    return Source(program.name, read_all_functions(directory),
                  open_recordings(directory, {"a.rxt"}, program), program);
}
} // namespace

int main(int count, char **arguments)
{
    if (count != 3)
        return 2;
    const std::filesystem::path directory = arguments[1];
    Counts counts;
    const Source pair("pair", read_functions(directory / "pair"), open_recordings(arguments[2]),
                      pair_program);
    test_places(pair.functions.at(2));
    test_source(pair, counts);
    test_source(open_inputs(directory / "inputs"), counts);
    test_source(open_samples(directory / "samples", "o0",
                             "c74f0168afb6ab5680fbf56150d38c98e14fa7ffe8c6061e68b8ca78fc6961ec",
                             0x2b74),
                counts);
    test_source(open_samples(directory / "samples", "o2",
                             "e169455fcc26c8249ca15c719d9173f676163664d45ce362218e7faf119f12b5",
                             0x2ba4),
                counts);
    std::printf("values for %zu registers, %zu places in memory and %zu that never change; %zu of "
                "them have several, %zu calls change one, %zu read one that was not there at the "
                "start, %zu recorded ways\n",
                counts.registers, counts.memory, counts.constant, counts.divided, counts.changed,
                counts.later, counts.labels);
    check(counts.registers >= 50 && counts.memory >= 4 && counts.constant >= 4 &&
              counts.divided >= 20 && counts.changed >= 5 && counts.later >= 1 &&
              counts.labels >= 50,
          "too few recorded values for inputs");
    if (failures == 0)
        std::puts("values for inputs: all checks passed");
    return failures != 0;
}
