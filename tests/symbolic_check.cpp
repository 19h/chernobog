// Compares translated functions with recordings, one executed instruction after the other.
//
//   chernobog_symbolic_check --program FILE --functions DIRECTORY [--runs COUNT]
//       --recording FILE...
//
// tests/ida_symbolic_code.py writes the directory. It has the steps of one function in each
// file, and the place of the program in functions.json. The result is JSON, and the program
// fails when an instruction did something else than recorded.
#include "symbolic/code/text.hpp"
#include "symbolic/recordings/translation_check.hpp"
#include "trace/file.hpp"
#include "trace/json.hpp"
#include <algorithm>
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
    std::vector<symbolic::Code> functions;
    for (const std::filesystem::path &path : files)
        functions.push_back(symbolic::parse_code(read_text(path.string())));
    if (functions.empty())
        throw std::runtime_error("there are no functions in the directory");
    image.isas = {find_isa(functions.front().architecture)};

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
