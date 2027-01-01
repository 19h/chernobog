// Compares translated functions with recordings, one executed instruction after the other, or the
// models of whole functions with their recorded calls.
//
//   chernobog_symbolic_check --program FILE --functions DIRECTORY [--runs COUNT]
//       [--models [--calls COUNT] [--search MILLISECONDS]] [--part NUMBER/COUNT]
//       --recording FILE...
//
// tests/ida_symbolic_code.py writes the directory. It has the steps of one function in each
// file, and the place of the program in functions.json. The result is JSON, and the program
// fails when an instruction or a model did something else than recorded.
#include "symbolic/code/text.hpp"
#include "symbolic/recordings/function_check.hpp"
#include "symbolic/recordings/labels.hpp"
#include "symbolic/recordings/translation_check.hpp"
#include "trace/file.hpp"
#include "trace/json.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>

namespace
{
using namespace chernobog;
using trace::Value;

std::string read_text(const std::string &path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
        throw std::runtime_error("cannot open " + path);
    std::ostringstream text;
    text << file.rdbuf();
    return text.str();
}

// Recordings of i386 programs name the processor, which has 64 bits.
trace::rxt::Isa find_isa(const std::string &architecture)
{
    using trace::rxt::Isa;
    for (const auto &[name, isa] :
         {std::pair("x86-64", Isa::x86_64), std::pair("i386", Isa::x86_64),
          std::pair("aarch64", Isa::aarch64), std::pair("aarch32", Isa::aarch32),
          std::pair("riscv64", Isa::riscv64)})
        if (architecture == name)
            return isa;
    throw std::runtime_error("recordings do not have the architecture " + architecture);
}

Value list_names(const std::set<std::string> &names)
{
    Value list = Value::list();
    for (const std::string &name : names)
        list.push(Value::text(name));
    return list;
}

Value describe(const symbolic::InstructionCheck &check)
{
    Value entry = Value::object();
    entry.set("address", Value::address(check.address));
    entry.set("executions", Value::number(check.executions));
    entry.set("compared", Value::number(check.compared));
    entry.set("wrong", Value::number(check.wrong));
    entry.set("call", Value::boolean(check.is_call));
    entry.set("unknown", list_names(check.unknown));
    entry.set("named", list_names(check.named));
    Value problems = Value::list();
    for (const symbolic::TranslationProblem &problem : check.problems)
    {
        Value row = Value::object();
        row.set("event", Value::number(problem.event));
        row.set("place", Value::text(problem.place));
        row.set("recorded", Value::text(problem.recorded));
        row.set("calculated", Value::text(problem.calculated));
        problems.push(std::move(row));
    }
    entry.set("problems", std::move(problems));
    return entry;
}

Value describe(const symbolic::FunctionCheck &check)
{
    Value entry = Value::object();
    entry.set("calls", Value::number(check.calls));
    entry.set("followed", Value::number(check.followed));
    entry.set("complete", Value::number(check.complete));
    entry.set("instructions", Value::number(check.instructions));
    entry.set("equal", Value::number(check.equal));
    Value unknown = Value::list();
    for (const auto &[what, seen] : check.unknown)
    {
        Value row = Value::object();
        row.set("place", Value::text(what.first));
        row.set("reason", Value::text(what.second));
        row.set("count", Value::number(seen.count));
        row.set("first", Value::number(seen.first));
        unknown.push(std::move(row));
    }
    entry.set("unknown", std::move(unknown));
    entry.set("wrong", Value::number(check.wrong));
    entry.set("ways", Value::number(check.ways.size()));
    entry.set("left_out", Value::number(check.left_out));
    const auto list = [](const std::map<std::string, uint64_t> &numbers)
    {
        Value object = Value::object();
        for (const auto &[name, number] : numbers)
            object.set(name, Value::number(number));
        return object;
    };
    entry.set("ends", list(check.ends));
    entry.set("refuted", list(check.refuted));
    Value problems = Value::list();
    for (const symbolic::FunctionProblem &problem : check.problems)
    {
        Value row = Value::object();
        row.set("event", Value::number(problem.event));
        row.set("block", Value::number(problem.block));
        row.set("place", Value::text(problem.place));
        row.set("recorded", Value::text(problem.recorded));
        row.set("calculated", Value::text(problem.calculated));
        problems.push(std::move(row));
    }
    entry.set("problems", std::move(problems));
    return entry;
}

Value describe(const std::map<symbolic::RecordedStep, symbolic::Seen> &steps)
{
    Value list = Value::list();
    for (const auto &[step, seen] : steps)
    {
        Value row = Value::object();
        row.set("from", Value::address(step.from));
        if (step.to != symbolic::RecordedStep::elsewhere)
            row.set("to", Value::address(step.to));
        row.set("count", Value::number(seen.count));
        row.set("first", Value::number(seen.first));
        list.push(std::move(row));
    }
    return list;
}

// How many ways have each label, and why some are unknown.
Value describe(const symbolic::Labels &labels)
{
    std::map<std::string, uint64_t> numbers;
    for (const auto &[way, entry] : labels.ways)
    {
        ++numbers[symbolic::name_of(entry.label)];
        if (entry.label == symbolic::Label::recorded)
            numbers["counted exactly"] += entry.is_exact;
        else if (entry.label == symbolic::Label::proved)
            numbers["without calls"] += entry.witness->given.empty();
        else if (entry.label == symbolic::Label::unknown)
            ++numbers[std::string("unknown: ") + symbolic::name_of(entry.reason)];
        numbers["uncertain"] += entry.is_uncertain;
    }
    numbers["questions"] = labels.questions;
    Value object = Value::object();
    for (const auto &[name, number] : numbers)
        object.set(name, Value::number(number));
    return object;
}

// Compares whole functions, each one with all recordings.
int compare_models(const std::vector<symbolic::Code> &functions, const trace::DatabaseImage &image,
                   const std::vector<std::string> &paths,
                   const symbolic::FunctionCheckOptions &options,
                   const symbolic::WitnessOptions &search)
{
    struct Recording
    {
        explicit Recording(const std::string &path, const trace::DatabaseImage &image,
                           const std::vector<const symbolic::Code *> &functions)
            : name(std::filesystem::path(path).filename().string()),
              store(trace::MappedFile::open(path)), mapping(store, image),
              calls(store, mapping, functions)
        {
        }
        std::string name;
        trace::Store store;
        trace::Mapping mapping;
        symbolic::RecordedCalls calls;
    };
    std::vector<const symbolic::Code *> all;
    for (const symbolic::Code &function : functions)
        all.push_back(&function);
    std::vector<std::unique_ptr<Recording>> recordings;
    for (const std::string &path : paths)
        recordings.push_back(std::make_unique<Recording>(path, image, all));
    std::vector<Value> rows(functions.size());
    std::atomic<uint64_t> wrong{0};
    trace::for_each_parallel(
        functions.size(),
        [&](size_t number)
        {
            const auto is_called = [&](const auto &each)
            { return !each->calls.list(number).empty(); };
            if (std::none_of(recordings.begin(), recordings.end(), is_called))
                return;
            const auto start = std::chrono::steady_clock::now();
            const symbolic::Description description = symbolic::describe(functions[number]);
            const auto described = std::chrono::steady_clock::now();
            Value row = Value::object();
            row.set("address", Value::address(functions[number].start));
            row.set("name", Value::text(functions[number].name));
            row.set("conditions", Value::number(description.answers.size()));
            Value checks = Value::object();
            std::deque<symbolic::RecordedWays> ways;
            std::deque<symbolic::FunctionCheck> found;
            std::vector<symbolic::Evidence> evidence;
            for (const auto &each : recordings)
            {
                symbolic::FunctionCheckOptions wanted = options;
                wanted.ways = &ways.emplace_back(
                    symbolic::count_ways(description, each->store, each->mapping));
                const symbolic::FunctionCheck &check = found.emplace_back(
                    symbolic::check_function(description, each->calls, number, wanted));
                evidence.push_back({wanted.ways, &check});
                wrong += check.wrong != 0 || !wanted.ways->refuted.empty();
                Value entry = describe(check);
                entry.set("refuted_steps", describe(wanted.ways->refuted));
                checks.set(each->name, std::move(entry));
            }
            row.set("recordings", std::move(checks));
            const auto checked = std::chrono::steady_clock::now();
            row.set("labels", describe(symbolic::label_ways(description, evidence, search)));
            const auto count = [](const auto &time)
            { return uint64_t(time / std::chrono::milliseconds(1)); };
            const uint64_t model_time = count(described - start),
                           check_time = count(checked - described),
                           label_time = count(std::chrono::steady_clock::now() - checked);
            row.set("model_milliseconds", Value::number(model_time));
            row.set("check_milliseconds", Value::number(check_time));
            row.set("label_milliseconds", Value::number(label_time));
            rows[number] = std::move(row);
            // Whoever waits wants to know why.
            if (model_time + check_time >= 20000)
                std::cerr << functions[number].name + ": " + std::to_string(model_time) +
                                 " ms for the model, " + std::to_string(check_time) +
                                 " ms for the comparison\n";
        });
    Value list = Value::list();
    for (Value &row : rows)
        if (!row.is_missing())
            list.push(std::move(row));
    Value answer = Value::object();
    answer.set("functions", std::move(list));
    std::cout << answer.json() << '\n';
    return wrong ? 1 : 0;
}

int run(const std::map<std::string, std::vector<std::string>> &options)
{
    const auto get = [&](const char *name) -> const std::vector<std::string> &
    {
        const auto found = options.find(name);
        if (found == options.end() || found->second.empty())
            throw std::runtime_error(std::string(name) + " is missing");
        return found->second;
    };
    trace::DatabaseImage image;
    const std::string &program = get("--program").front();
    image.format = trace::rxt::ImageFormat::elf;
    image.name = std::filesystem::path(program).filename().string();
    const auto bytes = trace::MappedFile::open(program);
    trace::Sha256 digest;
    digest.update(bytes->bytes());
    image.digest = digest.finish();
    const std::filesystem::path directory = get("--functions").front();
    const Value database = trace::parse_json(read_text((directory / "functions.json").string()));
    const auto get_address = [&](const char *name)
    {
        const Value *const value = database.find(name);
        if (!value || !value->get_text())
            throw std::runtime_error("functions.json has no " + std::string(name));
        return std::stoull(*value->get_text(), nullptr, 0);
    };
    image.base = get_address("base");
    image.size = get_address("size");
    const size_t most_runs =
        options.count("--runs") ? size_t(std::stoull(get("--runs").front())) : 256;

    std::vector<std::filesystem::path> files;
    for (const auto &entry : std::filesystem::directory_iterator(directory))
        if (entry.path().extension() == ".code")
            files.push_back(entry.path());
    std::sort(files.begin(), files.end());
    // Such as "2/8", for the second of eight runs that have all functions together.
    if (options.count("--part"))
    {
        const std::string &part = get("--part").front();
        const size_t number = size_t(std::stoull(part)),
                     count = size_t(std::stoull(part.substr(part.find('/') + 1)));
        std::vector<std::filesystem::path> some;
        for (size_t at = number - 1; at < files.size(); at += count)
            some.push_back(files[at]);
        files = std::move(some);
    }
    std::vector<symbolic::Code> functions;
    for (const std::filesystem::path &path : files)
        functions.push_back(symbolic::parse_code(read_text(path.string())));
    if (functions.empty())
        throw std::runtime_error("there are no functions in the directory");
    image.isas = {find_isa(functions.front().architecture)};
    if (options.count("--models"))
    {
        symbolic::FunctionCheckOptions check;
        symbolic::WitnessOptions search;
        if (options.count("--calls"))
            check.most_calls = size_t(std::stoull(get("--calls").front()));
        if (options.count("--search"))
            search.most = std::chrono::milliseconds(std::stoull(get("--search").front()));
        return compare_models(functions, image, get("--recording"), check, search);
    }

    uint64_t wrong = 0;
    Value recordings = Value::list();
    for (const std::string &path : get("--recording"))
    {
        const trace::Store store(trace::MappedFile::open(path));
        const trace::Mapping mapping(store, image);
        const symbolic::TranslationCheck check =
            symbolic::check_translation(functions, store, mapping, most_runs);
        Value entry = Value::object();
        entry.set("recording", Value::text(std::filesystem::path(path).filename().string()));
        entry.set("not_recorded", list_names(check.not_recorded));
        Value instructions = Value::list();
        for (const symbolic::InstructionCheck &each : check.instructions)
        {
            wrong += each.wrong != 0;
            instructions.push(describe(each));
        }
        entry.set("instructions", std::move(instructions));
        recordings.push(std::move(entry));
    }
    Value answer = Value::object();
    answer.set("functions", Value::number(functions.size()));
    answer.set("wrong_instructions", Value::number(wrong));
    answer.set("recordings", std::move(recordings));
    std::cout << answer.json() << '\n';
    return wrong ? 1 : 0;
}
} // namespace

int main(int count, char **arguments)
{
    std::map<std::string, std::vector<std::string>> options;
    std::string name;
    for (int at = 1; at < count; ++at)
        if (std::string(arguments[at]).rfind("--", 0) == 0)
            options[name = arguments[at]];
        else
            options[name].push_back(arguments[at]);
    try
    {
        return run(options);
    }
    catch (const std::exception &problem)
    {
        std::cerr << "chernobog_symbolic_check: " << problem.what() << '\n';
        return 2;
    }
}
