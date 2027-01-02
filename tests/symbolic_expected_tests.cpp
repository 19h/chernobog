// The texts of functions with a known source, which have to be as short as that. Each list of
// functions has a file with all of its texts. Somebody has read them next to the source.
//
//     chernobog_symbolic_expected_tests tests/fixtures/symbolic [OUTPUT]
//
// writes the texts of now into the directory OUTPUT.
#include "symbolic/code/builder.hpp"
#include "symbolic/code/text.hpp"
#include "symbolic/explore/describe.hpp"
#include "symbolic/print/assumed.hpp"
#include "symbolic/print/find.hpp"
#include "symbolic/print/tidy.hpp"
#include "symbolic/print/variables.hpp"
#include "symbolic_text.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <regex>
#include <sstream>

using namespace symbolic_tests;

namespace
{
// A slow computer shall find the same as a fast one.
constexpr unsigned patience = 50;

struct Prototype
{
    struct Argument
    {
        const char *name;
        uint32_t bits;
        // Of the numbers that it points at.
        uint32_t target_bits = 0;
    };
    // None for a function without a result.
    uint32_t result_bits = 0;
    std::vector<Argument> arguments;
};

const std::map<std::string, Prototype> &prototypes()
{
    static const std::map<std::string, Prototype> all = {
        {"add_opaque", {32, {{"a", 32}, {"b", 32}}}},
        {"add_setting", {32, {{"x", 32}}}},
        {"add_squares", {32, {{"a", 32}, {"b", 32}}}},
        {"call_system", {64, {{"number", 64}, {"first", 64}, {"second", 64}, {"third", 64}}}},
        {"check", {32, {{"value", 32}}}},
        {"copy", {0, {{"to", 64, 8}, {"from", 64, 8}, {"size", 64}}}},
        {"digest", {32, {{"data", 64, 8}, {"size", 32}}}},
        {"factorial", {64, {{"n", 64}}}},
        {"find_model", {32, {{"leaf", 32}}}},
        {"find_process", {64, {}}},
        {"find_secret", {32, {{"x", 64}}}},
        {"flat", {32, {{"a", 32}, {"b", 32}}}},
        {"leave", {0, {{"status", 64}}}},
        {"mixed", {32, {{"x", 32}, {"y", 32}, {"kind", 32}}}},
        {"multiply", {0, {{"to", 64, 32}, {"a", 64, 32}, {"b", 64, 32}, {"size", 32}}}},
        {"next_factorial", {64, {{"n", 64}}}},
        {"read_clock", {64, {}}},
        {"seven", {32, {}}},
        {"sort", {0, {{"values", 64, 32}, {"count", 32}}}},
        {"square", {32, {{"x", 32}}}},
        {"stop", {0, {}}},
        {"store", {0, {{"place", 64, 32}, {"value", 32}}}},
        {"sum_matrix", {32, {{"matrix", 64, 32}, {"rows", 32}, {"columns", 32}}}},
        {"wait_always", {0, {}}}};
    return all;
}

// A number of each size, and then a pointer to each of them.
Names make_names(const std::map<uint64_t, std::string> &settings)
{
    Names names;
    for (const bool is_pointer : {false, true})
        for (uint32_t at = 0; at < 4; ++at)
            names.types.push_back({is_pointer ? Type::Kind::pointer : Type::Kind::value,
                                   "",
                                   is_pointer ? 8 : uint64_t(1) << at,
                                   is_pointer ? at : Type::none,
                                   {}});
    for (const auto &[address, name] : settings)
        names.items[address] = {name, 4, 2};
    return names;
}

Signature make_signature(const Code &code, const Prototype &prototype)
{
    const auto find = [&](const char *name, uint32_t bits)
    {
        for (const Register &each : code.registers)
            if (each.name == name)
                return Place{each.place.offset, bits / 8};
        throw std::runtime_error(std::string("no register ") + name);
    };
    Signature signature;
    const char *const registers[] = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
    for (const char *name : registers)
        signature.passed.push_back(find(name, 64));
    for (const Prototype::Argument &each : prototype.arguments)
    {
        Signature::Parameter &parameter = signature.parameters.emplace_back();
        parameter.name = each.name;
        parameter.place = find(registers[signature.parameters.size() - 1], each.bits);
        parameter.bits = each.bits;
        for (uint32_t at = 0; at < 4; ++at)
            if (each.target_bits == 8u << at)
                parameter.type = 4 + at;
    }
    if (prototype.result_bits != 0)
        signature.results.push_back(find("rax", prototype.result_bits));
    for (const char *name : {"rbx", "rbp", "r12", "r13", "r14", "r15"})
        signature.saved.push_back(find(name, 64));
    return signature;
}

std::string read(const std::filesystem::path &path)
{
    std::ifstream file(path, std::ios::binary);
    std::ostringstream content;
    content << file.rdbuf();
    std::string text = content.str();
    text.erase(std::remove(text.begin(), text.end(), '\r'), text.end());
    return text;
}

struct Written
{
    std::unique_ptr<const Code> code;
    Signature signature;
    Outline outline;
    Text text;
    std::string content;
};
Written write(const Code &code, const Signature &signature, const Names &names)
{
    Description description = describe(code);
    Written written;
    written.signature = signature;
    OutlineOptions options;
    options.patience = patience;
    written.outline = make_outline(*description.model, written.signature, options);
    tidy(written.outline);
    written.text = write_text(*description.code, written.outline, written.signature, names);
    std::vector<Line> lines =
        write_assumptions(list_assumptions(*description.model, written.outline, written.text));
    lines.insert(lines.end(), written.text.lines.begin(), written.text.lines.end());
    written.text.lines = std::move(lines);
    written.content = to_text(written.text);
    written.code = std::move(description.code);
    return written;
}
Written write(const Code &code, const Names &names)
{
    const auto prototype = prototypes().find(code.name);
    if (prototype == prototypes().end())
        throw std::runtime_error("no prototype of " + code.name);
    return write(code, make_signature(code, prototype->second), names);
}

// A small function that leaves from its last block. It has four registers, and then the stack
// pointer. Each instruction of a block begins with a mark.
constexpr uint32_t stack_offset = 32;
Code make_example(uint32_t blocks)
{
    Code code;
    code.name = "example";
    code.architecture = "test";
    code.start = 0x1000;
    code.register_bytes = stack_offset + 8;
    code.stack_pointer = stack_offset;
    for (uint32_t at = 0; at < 4; ++at)
        code.registers.push_back({{at * 8, 8}, "r" + std::to_string(at), false});
    code.registers.push_back({{stack_offset, 8}, "rsp", false});
    code.blocks.resize(blocks);
    for (uint32_t number = 0; number < blocks; ++number)
        code.blocks[number].marks.push_back({code.start + number * 16, 8, 0});
    return code;
}
void leave(Code &code, uint64_t frame)
{
    Block &block = code.blocks.back();
    Builder b(code, block);
    const uint32_t stack = b.move(b.read({stack_offset, 8}), frame);
    b.write(stack_offset, b.move(stack, 8));
    block.end = Block::End::computed;
    block.value = b.load(stack, 64);
    check_code(code);
}

// Each function from its first line on.
std::map<std::string, std::string> split(const std::string &content)
{
    std::map<std::string, std::string> functions;
    std::istringstream lines(content);
    std::string text, name;
    for (std::string line; std::getline(lines, line);)
    {
        text += line + "\n";
        // The first one with a bracket that is no comment.
        if (name.empty() && line.compare(0, 2, "//") != 0)
            if (const size_t end = line.find('('); end != std::string::npos)
            {
                const size_t start = line.find_last_of(" *", end) + 1;
                name = line.substr(start, end - start);
            }
        if (line == "}")
        {
            functions[name] = text;
            text.clear();
            name.clear();
        }
    }
    return functions;
}

// Where variables get their values.
struct Counts
{
    size_t variables = 0, registers = 0, results = 0, stores = 0, parameters = 0;
};
void test_variables(const Written &written, Counts &counts);
void test_list(const std::filesystem::path &root, const std::string &list,
               const std::map<uint64_t, std::string> &settings, const std::filesystem::path &output,
               Counts &counts)
{
    std::vector<std::filesystem::path> files;
    for (const auto &entry : std::filesystem::directory_iterator(root / list))
        if (entry.path().extension() == ".code")
            files.push_back(entry.path());
    std::sort(files.begin(), files.end());
    const std::filesystem::path path = root / (list + ".txt");
    std::map<std::string, std::string> expected = split(read(path));
    std::string all;
    for (const std::filesystem::path &file : files)
    {
        const std::string name = list + ": " + file.stem().string();
        try
        {
            const Code code = parse_code(read(file));
            const Written written = write(code, make_names(settings));
            all += written.content;
            check(written.content == expected[code.name],
                  name + ":\n" + written.content + "instead of\n" + expected[code.name]);
            expected.erase(code.name);
            TextReader(written.content, 64, written.text.names);
            test_variables(written, counts);
        }
        catch (const std::exception &problem)
        {
            check(false, name + ": " + problem.what());
        }
    }
    for (const auto &[name, text] : expected)
        check(false, list + ": there is no function " + name);
    if (!output.empty())
    {
        std::string name = list;
        std::replace(name.begin(), name.end(), '/', '-');
        std::ofstream(output / (name + ".txt"), std::ios::binary) << all;
    }
}

// The lines with a variable, as somebody would find them who only has the text.
VariableLines find_in_words(const std::string &content, const std::string &name)
{
    // A list of variables in front of `=`, and the number of rounds of a loop.
    const std::string list = "(?:\\w+, )*" + name + "(?:, \\w+)* = ";
    const std::regex set("^ *(?:for \\()?" + list), counted("; " + name + " = .*\\) \\{$"),
        declared("^    (?!return )([a-z]\\w* \\**)(?:\\*?\\w+, )*\\*?" + name +
                 "(?:, \\*?\\w+)*;$"),
        parameter("^\\w.*[(,] ?([a-z]\\w* \\**)" + name + "[,)]"), whole("\\b" + name + "\\b");
    VariableLines found;
    std::istringstream lines(content);
    std::string line;
    for (size_t at = 0; std::getline(lines, line); ++at)
    {
        std::smatch parts;
        if (line.compare(0, 2, "//") == 0)
            continue;
        if (std::regex_search(line, parts, declared) || std::regex_search(line, parts, parameter))
        {
            found.type = parts[1];
            continue;
        }
        const auto count = [&](const std::regex &what)
        {
            return std::distance(std::sregex_iterator(line.begin(), line.end(), what),
                                 std::sregex_iterator());
        };
        const auto values = count(set) + count(counted);
        if (values != 0)
            found.set.push_back(at);
        if (count(whole) > values)
            found.used.push_back(at);
    }
    return found;
}

// What an instruction does that gives a variable its value.
bool does_what_it_says(const Code &code, const Outline::Source &source)
{
    for (const Block &block : code.blocks)
        for (size_t at = 0; at < block.marks.size(); ++at)
        {
            const Mark &mark = block.marks[at];
            if (mark.address != source.address ||
                (source.returned && *source.returned != mark.address + mark.size))
                continue;
            const size_t end =
                at + 1 < block.marks.size() ? block.marks[at + 1].first : block.steps.size();
            for (size_t number = mark.first; number < end; ++number)
            {
                const Step &step = block.steps[number];
                if (!source.place && step.op == Op::store)
                    return true;
                if (source.place && !source.returned && step.op == Op::write &&
                    source.place->overlaps(
                        {uint32_t(step.value), block.steps[step.of[0]].bits / 8u}))
                    return true;
                if (source.place && source.returned && step.op == Op::call)
                    for (const Place &each : code.calls[step.value].results)
                        if (each.overlaps(*source.place))
                            return true;
            }
        }
    return false;
}

void test_variables(const Written &written, Counts &counts)
{
    const std::string &function = written.code->name;
    const std::map<std::string, VariableNote> notes =
        list_variables(*written.code, written.outline, written.text);
    for (const auto &[name, term] : written.text.variables)
    {
        ++counts.variables;
        const std::string what = function + ", " + name;
        const auto lines = find_variable(written.text, name);
        if (!check(lines && notes.count(name) != 0, what + ": it is not there"))
            continue;
        const VariableLines expected = find_in_words(written.content, name);
        check(lines->type == expected.type && !lines->type.empty(),
              what + ": \"" + lines->type + "\" instead of \"" + expected.type + "\"");
        check(lines->set == expected.set && lines->used == expected.used,
              what + ": the lines are others\n" + written.content);
        const VariableNote &note = notes.at(name);
        const bool is_parameter = note.kind == Outline::Variable::Kind::parameter;
        check(is_parameter == lines->set.empty(), what + ": a parameter, or a value from a line");
        for (const VariableNote::Source &each : note.sources)
        {
            counts.parameters += is_parameter && each.address == written.code->start &&
                                 !each.of.empty() && each.of.find(':') == std::string::npos;
            check(is_parameter == each.lines.empty() &&
                      std::adjacent_find(each.lines.begin(), each.lines.end(),
                                         std::greater_equal<>()) == each.lines.end() &&
                      std::includes(lines->set.begin(), lines->set.end(), each.lines.begin(),
                                    each.lines.end()),
                  what + ": the lines for the instruction at " + to_hexadecimal(each.address));
        }
    }
    for (const Outline::Variable &variable : written.outline.variables)
        for (const Outline::Source &source : variable.sources)
        {
            check(does_what_it_says(*written.code, source), function + ": the instruction at " +
                                                                to_hexadecimal(source.address) +
                                                                " gives no variable a value");
            ++(!source.place ? counts.stores : source.returned ? counts.results : counts.registers);
        }
    check_sources(written.outline, written.text);
}

// One line gives three variables a value.
void test_results(Counts &counts)
{
    Code code = make_example(1);
    Builder b(code, code.blocks[0]);
    Call call;
    call.name = "divide";
    call.target = b.address(0x9000);
    call.results = {{0, 8}, {8, 8}, {16, 8}};
    b.call(std::move(call));
    code.blocks[0].marks.push_back({code.start + 8, 8, uint32_t(b.count())});
    for (uint32_t at = 0; at < 3; ++at)
        b.store(b.address(0x5000 + at * 8), b.read({at * 8, 8}));
    leave(code, 0);
    const Written written = write(code, Signature(), make_names({}));
    check(written.content.find("v1, v2, v3 = divide") != std::string::npos,
          "a list of results:\n" + written.content);
    test_variables(written, counts);
}

// Two ways lead to the same node, and each one has its own instruction for a variable. One line
// writes both, with both instructions.
void test_ways_in_a_line()
{
    Code code = make_example(4);
    {
        Builder b(code, code.blocks[0]);
        code.blocks[0].end = Block::End::branch;
        code.blocks[0].value = b.calculate(Op::below, b.read({8, 8}), b.number(64, 5));
        code.blocks[0].targets = {{1, {}}, {2, {}}};
    }
    for (const uint32_t number : {1, 2})
    {
        Builder b(code, code.blocks[number]);
        b.write(0, b.number(64, number * 11));
        code.blocks[number].end = Block::End::go;
        code.blocks[number].targets = {{3, {}}};
    }
    {
        Builder b(code, code.blocks[3]);
        b.store(b.address(0x5000), b.read({0, 8}));
    }
    leave(code, 0);
    ExploreOptions options;
    options.is_quick = true;
    const std::unique_ptr<Model> model = explore(code, options);
    const Signature signature;
    Outline outline = make_outline(*model, signature);
    // `tidy` would make one way of them, because the numbers are short.
    for (Outline::Way &way : outline.nodes[0].ways)
    {
        const Outline::Way next = outline.nodes[way.target].ways.at(0);
        way.target = next.target;
        way.values = next.values;
    }
    const Text text = write_text(code, outline, signature);
    std::set<uint64_t> addresses;
    for (const Line &line : text.lines)
        for (const Outline::Given &each : line.given)
            for (const Outline::Source &source : each.sources)
                addresses.insert(source.address);
    check(addresses == std::set<uint64_t>{code.start + 16, code.start + 32} &&
              to_text(text).find("v1 = r1 < 5 ? 11 : 22;") != std::string::npos,
          "two ways in a line:\n" + to_text(text));
}

// What a function assumes when it uses pointers of a kind, and still returns to its caller.
// It has a frame, its first parameter is `place`, and a call leaves any value in `r1`.
void test_assumptions()
{
    const auto call = [](Builder &b, const std::string &name)
    {
        Call result;
        result.name = name;
        result.target = b.address(0x9000);
        result.results = {{0, 8}};
        result.spoiled = {{8, 8}};
        b.call(std::move(result));
    };
    const auto store = [](Builder &b, uint32_t address) { b.store(address, b.number(64, 6)); };
    struct Example
    {
        std::string name, comments;
        std::function<void(Builder &)> write;
    };
    const std::string outside = " does not point into the frame.\n",
                      kept = " changes the frame only where it has an address of it.\n";
    const std::vector<Example> examples{
        {"nothing", "", [&](Builder &b) { store(b, b.move(b.read({stack_offset, 8}), 16)); }},
        {"a parameter", "// Assumed: place" + outside,
         [&](Builder &b) { store(b, b.move(b.read({0, 8}), 24)); }},
        {"another register", "// Assumed: r2" + outside,
         [&](Builder &b) { store(b, b.read({16, 8})); }},
        {"two of them", "// Assumed: place and r2 do not point into the frame.\n",
         [&](Builder &b)
         {
             const uint32_t is_small = b.calculate(Op::below, b.read({24, 8}), b.number(64, 5));
             store(b, b.choose(is_small, b.read({0, 8}), b.read({16, 8})));
         }},
        {"memory", "// Assumed: a pointer from memory" + outside,
         [&](Builder &b) { store(b, b.load(b.address(0x5000), 64)); }},
        {"the program", "// Assumed: an address of the program" + outside,
         [&](Builder &b) { store(b, b.address(0x5000)); }},
        {"a number", "// Assumed: a calculated number" + outside, [&](Builder &b)
         { store(b, b.calculate(Op::bit_xor, b.read({0, 8}), b.number(64, 0x1234))); }},
        {"a call", "// Assumed: f" + kept, [&](Builder &b) { call(b, "f"); }},
        {"a call without a name", "// Assumed: a function" + kept,
         [&](Builder &b) { call(b, ""); }},
        {"a result", "// Assumed: the result of make" + outside + "// Assumed: make" + kept,
         [&](Builder &b)
         {
             call(b, "make");
             store(b, b.read({0, 8}));
         }},
        {"what a call leaves", "// Assumed: a register after f" + outside + "// Assumed: f" + kept,
         [&](Builder &b)
         {
             call(b, "f");
             store(b, b.read({8, 8}));
         }},
        {"from outside", "// Assumed: the result of ask" + outside,
         [&](Builder &b) { store(b, b.outside(64, "ask", {})); }},
        {"an index", "// Assumed: a calculated address in the frame stays there.\n",
         [&](Builder &b)
         {
             const uint32_t index = b.calculate(Op::multiply, b.read({0, 8}), b.number(64, 8));
             store(b, b.calculate(Op::add, b.read({stack_offset, 8}), index));
         }},
        {"many calls",
         "// Assumed: f1, f2, f3, f4, f5, f6 and 2 more change the frame only where they have an "
         "address of it.\n",
         [&](Builder &b)
         {
             for (const char *name : {"f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"})
                 call(b, name);
         }},
        {"a register that nothing needs", "// Assumed: f" + kept,
         [&](Builder &b)
         {
             call(b, "f");
             b.write(0, b.load(b.read({16, 8}), 64));
         }},
        {"registers after a call",
         "// Assumed: an address of the program" + outside + "// Assumed: f" + kept +
             "// Assumed: called functions keep r2 and r3.\n",
         [&](Builder &b)
         {
             call(b, "f");
             const uint32_t answer = b.outside(64, "ask", {b.read({24, 8})});
             b.store(b.address(0x5000), b.calculate(Op::bit_xor, b.read({16, 8}), answer));
         }},
        // The documentation of a system tells which registers it keeps.
        {"a register after a system call", "// Assumed: an address of the program" + outside,
         [&](Builder &b)
         {
             Call system;
             system.kind = Call::Kind::system;
             system.name = "sys_ask";
             system.writes_memory = false;
             b.call(std::move(system));
             b.store(b.address(0x5000), b.read({16, 8}));
         }}};
    for (const Example &example : examples)
    {
        Code code = make_example(1);
        Builder b(code, code.blocks[0]);
        b.write(stack_offset, b.move(b.read({stack_offset, 8}), uint64_t(0) - 64));
        example.write(b);
        leave(code, 64);

        Signature signature;
        signature.parameters.push_back({"place", Place{0, 8}, 0, 64});
        const Description description = describe(code);
        Outline outline = make_outline(*description.model, signature);
        tidy(outline);
        const Text text = write_text(*description.code, outline, signature);
        const std::vector<Assumed> all = list_assumptions(*description.model, outline, text);
        std::string comments;
        for (const Line &line : write_assumptions(all))
            for (const Token &token : line.tokens)
                comments += token.text + "\n";
        check(comments == example.comments, "what is assumed about " + example.name + ":\n" +
                                                comments + "instead of\n" + example.comments +
                                                to_text(text));
        check(all.size() != 1 || comments == "// Assumed: " + to_text(all[0]) + ".\n",
              example.name + ": one assumption alone");
        for (const Assumed &each : all)
            check(each.kind != Assumption::Kind::registers ||
                      each.addresses == std::vector<uint64_t>{code.start},
                  example.name + ": where " + each.thing + " is needed");
    }
    // No register is left out, however many there are.
    std::vector<Assumed> many;
    for (const char *name : {"r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"})
        many.push_back({Assumption::Kind::registers, name, {}});
    const std::vector<Line> lines = write_assumptions(many);
    check(lines.size() == 1 && lines[0].tokens.size() == 1 &&
              lines[0].tokens[0].text ==
                  "// Assumed: called functions keep r1, r2, r3, r4, r5, r6, r7 and r8.",
          "many registers that called functions keep");
}

// Somebody gives variables other names, and only the names change.
struct Renamed
{
    std::string name;
    std::optional<std::string> instead;
};
void check_names(Written &before, const Names &names, const std::vector<Renamed> &all,
                 const std::string &what)
{
    std::string expected =
        to_text(write_text(*before.code, before.outline, before.signature, make_names({})));
    for (const Renamed &each : all)
        if (each.instead)
            expected =
                std::regex_replace(expected, std::regex("\\b" + each.name + "\\b"), *each.instead);
    const std::string text =
        to_text(write_text(*before.code, before.outline, before.signature, names));
    check(text == expected,
          before.code->name + ", " + what + ":\n" + text + "instead of\n" + expected);
}

// A variable that gets its first value from a number.
void test_renamed(const std::filesystem::path &file)
{
    Written before = write(parse_code(read(file)), make_names({}));
    const std::string old = "v1";
    const auto found = before.text.variables.find(old);
    if (!check(found != before.text.variables.end(), "no variable " + old))
        return;
    for (const Outline::Variable &each : before.outline.variables)
    {
        if (each.term != found->second)
            continue;
        Names names = make_names({});
        if (each.slot)
        {
            names.slots[*each.slot] = {"hash", 4, 2};
            check_names(before, names, {{old, "hash"}}, "a name for a place in the frame");
            continue;
        }
        if (!check(!each.sources.empty(), "no instruction writes " + old))
            continue;
        for (const Outline::Source &source : each.sources)
        {
            if (!check(source.place.has_value(), "no register has " + old))
                continue;
            names.variables = {{"", source.address, *source.place},
                               {"hash", source.address, *source.place}};
            check_names(before, names, {{old, "hash"}}, "a name");
            names.variables = {{"hash", source.address, {before.code->stack_pointer, 8}}};
            check_names(before, names, {}, "a name for another register");
        }
        // No instruction of the function is there.
        names.variables = {
            {"hash", before.code->start - 1, each.sources[0].place.value_or(Place())}};
        check_names(before, names, {}, "a name at another instruction");
    }
}

// Two variables are in the same register, one after the other. The second one gets its first
// value from a number.
void test_names_in_a_register()
{
    Code code = make_example(3);
    {
        Builder b(code, code.blocks[0]);
        b.write(0, b.outside(64, "clock", {}));
        b.store(b.read({16, 8}), b.read({0, 8}));
        code.blocks[0].marks.push_back({code.start + 8, 8, uint32_t(b.count())});
        b.write(0, b.number(64, 0));
        b.write(24, b.number(64, 0));
        code.blocks[0].end = Block::End::go;
        code.blocks[0].targets = {{1, {}}};
    }
    {
        Builder b(code, code.blocks[1]);
        const uint32_t round = b.read({24, 8});
        const uint32_t place = b.calculate(Op::multiply, round, b.number(64, 8));
        const uint32_t value = b.load(b.calculate(Op::add, b.read({8, 8}), place), 64);
        b.write(0, b.calculate(Op::add, b.read({0, 8}), value));
        b.write(24, b.move(round, 1));
        code.blocks[1].end = Block::End::branch;
        code.blocks[1].value = b.calculate(Op::below, b.read({24, 8}), b.number(64, 9));
        code.blocks[1].targets = {{1, {}}, {2, {}}};
    }
    {
        Builder b(code, code.blocks[2]);
        b.store(b.move(b.read({16, 8}), 8), b.read({0, 8}));
    }
    leave(code, 0);
    Written before = write(code, Signature(), make_names({}));
    check(before.content.find("v1 = clock();") != std::string::npos &&
              before.content.find("v2 = v2 + ") != std::string::npos,
          "two variables:\n" + before.content);
    const Place place{0, 8};
    Names names = make_names({});
    names.variables.push_back({"time", code.start, place});
    check_names(before, names, {{"v1", "time"}}, "a name for the first one");
    names.variables.push_back({"sum", code.start + 8, place});
    check_names(before, names, {{"v1", "time"}, {"v2", "sum"}}, "names for both");
    names.variables.erase(names.variables.begin());
    check_names(before, names, {{"v2", "sum"}}, "a name for the second one");
}

// `add_squares` calls `square`, whose result is an argument of `store`.
void test_calls(const std::filesystem::path &file)
{
    const Code code = parse_code(read(file));
    Names names = make_names({});
    for (const Block &block : code.blocks)
        for (const Step &step : block.steps)
            if (step.op == Op::call)
            {
                const Call &call = code.calls.at(size_t(step.value));
                names.items[block.steps[call.target].value] = {call.name, 0, Type::none};
            }
    check(names.items.size() == 2, "the addresses of two functions");
    const auto expect = [&](const Code &changed, const std::string &line, const std::string &what)
    {
        const std::string text = write(changed, names).content;
        check(text.find("square(a, b, ...);\n    " + line + "\n") != std::string::npos,
              what + ": no line " + line + " in\n" + text);
    };
    expect(code, "store(&local_14, v1, ...);", "a call of a function with a name");
    // The database knows the registers with arguments. What `square` has left in the others is
    // nothing that `store` gets, and an address in the frame is.
    const auto keep = [&](size_t first, size_t count)
    {
        Code changed = code;
        for (Call &call : changed.calls)
            if (call.name == "store")
                call.more = {call.more.begin() + ptrdiff_t(first),
                             call.more.begin() + ptrdiff_t(first + count)};
        return changed;
    };
    expect(keep(0, 2), "store(&local_14, v1);", "both arguments");
    expect(keep(0, 1), "store(&local_14);", "the first argument");
    expect(keep(1, 1), "store(v1, rdi: &local_14);", "an address in another register");
}

// Each line belongs to the instruction that does what it says.
void test_addresses()
{
    Code code = make_example(1);
    {
        Builder b(code, code.blocks[0]);
        const auto begin = [&](uint64_t distance)
        { code.blocks[0].marks.push_back({code.start + distance, 4, uint32_t(b.count())}); };
        b.write(0, b.load(b.read({8, 8}), 64));
        begin(4);
        b.write(24, b.calculate(Op::multiply, b.read({0, 8}), b.read({0, 8})));
        begin(8);
        b.store(b.read({8, 8}), b.read({16, 8}));
        begin(12);
        b.store(b.read({16, 8}), b.read({24, 8}));
        begin(16);
    }
    leave(code, 0);
    const Written written = write(code, Signature(), make_names({}));
    const std::vector<std::pair<std::string, uint64_t>> expected{
        {"v1 = u64[r1];", 0}, {"u64[r1] = r2;", 8}, {"u64[r2] = v1 * v1;", 12}, {"return;", 16}};
    for (const auto &[text, distance] : expected)
    {
        size_t count = 0;
        for (const Line &line : written.text.lines)
        {
            std::string all;
            for (const Token &token : line.tokens)
                all += token.text;
            if (all != text)
                continue;
            ++count;
            check(line.address == code.start + distance, "another address of: " + text);
        }
        check(count == 1, "no line, or several: " + text + "\n" + written.content);
    }
}

// Each variable that a line gives a value gets a name at the instruction of that line.
size_t test_names_at_lines(const std::filesystem::path &file)
{
    Written before = write(parse_code(read(file)), make_names({}));
    std::map<Term, const Outline::Variable *> variables;
    for (const Outline::Variable &each : before.outline.variables)
        if (each.place)
            variables[each.term] = &each;
    std::map<Term, std::string> shown;
    for (const auto &[name, term] : before.text.variables)
        shown[term] = name;
    // The variables that an instruction gives a value.
    std::map<uint64_t, std::set<Term>> written;
    for (const Outline::Node &node : before.outline.nodes)
        for (const Outline::Statement &statement : node.statements)
            for (Term to : statement.to)
                if (variables.count(to) != 0 && shown.count(to) != 0)
                {
                    const std::vector<Mark> &marks = before.code->blocks[statement.block].marks;
                    const auto next = std::find_if(marks.begin(), marks.end(), [&](const Mark &mark)
                                                   { return mark.first > statement.step; });
                    if (next != marks.begin())
                        written[std::prev(next)->address].insert(to);
                }
    size_t names_found = 0;
    for (const auto &[address, terms] : written)
        if (terms.size() == 1)
        {
            const Term term = *terms.begin();
            Names names = make_names({});
            names.variables.push_back({"renamed", address, *variables.at(term)->place});
            check_names(before, names, {{shown.at(term), "renamed"}}, "a name at a line");
            ++names_found;
        }
    return names_found;
}
} // namespace

int main(int count, char **arguments)
{
    if (count < 2)
    {
        std::cerr << "usage: chernobog_symbolic_expected_tests DIRECTORY [OUTPUT]\n";
        return 2;
    }
    const std::filesystem::path root = arguments[1], output = count > 2 ? arguments[2] : "";
    Counts counts;
    test_list(root, "obfuscated", {{0x4b50d0, "opaque_x"}, {0x4b6a90, "bias"}}, output, counts);
    test_list(root, "samples/o0", {{0x202af0, "setting"}}, output, counts);
    test_list(root, "samples/o2", {{0x202b20, "setting"}}, output, counts);
    std::cout << counts.variables << " variables, with values from " << counts.registers
              << " registers, " << counts.results << " calls, " << counts.stores << " stores and "
              << counts.parameters << " callers\n";
    check(counts.registers >= 20 && counts.results >= 5 && counts.stores >= 8 &&
              counts.parameters >= 30,
          "too few instructions that give a variable a value");
    test_results(counts);
    test_ways_in_a_line();
    test_assumptions();
    test_names_in_a_register();
    test_addresses();
    test_calls(root / "samples/o0/add_squares.code");
    for (const char *name : {"samples/o0/digest.code", "samples/o2/digest.code"})
        test_renamed(root / name);
    size_t named = 0;
    for (const char *list : {"samples/o0", "samples/o2"})
        for (const auto &entry : std::filesystem::directory_iterator(root / list))
            named += test_names_at_lines(entry.path());
    check(named >= 10, "only " + std::to_string(named) + " variables with a name at a line");
    std::cout << (failures == 0 ? "the texts are as expected\n" : "some texts are different\n");
    return failures == 0 ? 0 : 1;
}
