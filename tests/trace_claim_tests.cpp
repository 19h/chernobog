// Claims about a program: their files, their arithmetic, and what recordings tell about them.
// Random programs write down everything that they do, so that the results are known without
// asking the recording.
#include "trace/claim_report.hpp"
#include "trace/file.hpp"
#include "trace/rxt/system.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <string>

using namespace chernobog::trace;

namespace
{
using What = Claim::Kind;
using Op = Term::Op;
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    if (++failures <= 30)
        std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    return false;
}

template <class Action> std::string refusal(const Action &action)
{
    try
    {
        action();
    }
    catch (const std::invalid_argument &error)
    {
        return error.what();
    }
    return "";
}

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t value = state;
        value = (value ^ value >> 30) * 0xbf58476d1ce4e5b9;
        value = (value ^ value >> 27) * 0x94d049bb133111eb;
        return value ^ value >> 31;
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
};

// ---- Terms ----

Term number(uint64_t value, uint8_t bits = 32)
{
    return {Op::number, bits, value, {}};
}
Term input(uint64_t which, uint8_t bits = 32)
{
    return {Op::input, bits, which, {}};
}
Term make(Op op, uint8_t bits, std::vector<Term> of) { return {op, bits, 0, std::move(of)}; }

void test_terms()
{
    struct Example
    {
        Op op;
        uint8_t bits, operand_bits;
        uint64_t left, right, result;
    };
    const Example examples[] = {
        {Op::add, 32, 32, 0xffffffff, 2, 1},
        {Op::subtract, 8, 8, 1, 2, 0xff},
        {Op::multiply, 16, 16, 0x1234, 0x100, 0x3400},
        {Op::multiply, 64, 64, ~uint64_t(0), ~uint64_t(0), 1},
        {Op::divide, 32, 32, 0xfffffffe, 2, 0x7fffffff},
        {Op::bit_and, 32, 32, 0xff00ff00, 0x0ff00ff0, 0x0f000f00},
        {Op::bit_or, 32, 32, 0xff00ff00, 0x0ff00ff0, 0xfff0fff0},
        {Op::bit_xor, 32, 32, 0xff00ff00, 0x0ff00ff0, 0xf0f0f0f0},
        {Op::bit_not, 16, 16, 0x00ff, 0, 0xff00},
        {Op::negate, 32, 32, 1, 0, 0xffffffff},
        {Op::negate, 64, 64, uint64_t(1) << 63, 0, uint64_t(1) << 63},
        {Op::zero_extend, 64, 8, 0xff, 0, 0xff},
        {Op::sign_extend, 64, 8, 0x80, 0, 0xffffffffffffff80},
        {Op::sign_extend, 32, 16, 0x7fff, 0, 0x7fff},
        {Op::low, 8, 32, 0x12345678, 0, 0x78},
        {Op::high, 8, 32, 0x12345678, 0, 0x12},
        {Op::high, 32, 64, 0x123456789abcdef0, 0, 0x12345678},
        {Op::shift_left, 32, 32, 0x80000001, 1, 2},
        {Op::shift_left, 32, 32, 1, 32, 0},
        {Op::shift_right, 32, 32, 0x80000001, 1, 0x40000000},
        {Op::shift_right, 64, 64, ~uint64_t(0), 64, 0},
        {Op::shift_right_signed, 32, 32, 0x80000000, 4, 0xf8000000},
        {Op::shift_right_signed, 32, 32, 0x80000000, 200, 0xffffffff},
        {Op::shift_right_signed, 32, 32, 0x7fffffff, 200, 0},
        {Op::equal, 8, 32, 5, 5, 1},
        {Op::equal, 8, 32, 5, 6, 0},
        {Op::unequal, 8, 32, 5, 6, 1},
        {Op::below, 8, 32, 0xffffffff, 1, 0},
        {Op::below, 8, 32, 1, 0xffffffff, 1},
        {Op::less, 8, 32, 0xffffffff, 1, 1},
        {Op::less, 8, 32, 1, 0xffffffff, 0},
    };
    std::set<Op> done;
    for (const Example &example : examples)
    {
        const std::string name = std::string("the operation ") + name_of(example.op);
        std::vector<Term> operands = {input(0, example.operand_bits)};
        const bool is_shift = example.op == Op::shift_left || example.op == Op::shift_right ||
                              example.op == Op::shift_right_signed;
        if (count_operands(example.op) == 2)
            operands.push_back(input(1, is_shift ? 8 : example.operand_bits));
        const Term term = make(example.op, example.bits, std::move(operands));
        check_term(term, 2);
        // Bits that nobody has asked for do not matter.
        const uint64_t rest = example.operand_bits < 64 ? ~uint64_t(0) << example.operand_bits : 0;
        check(calculate(term, {example.left | rest, example.right | (is_shift ? 0x100 : rest)}) ==
                  example.result,
              name);
        check(find_operation(name_of(example.op)) == example.op, name + " by its name");
        done.insert(example.op);
    }
    // And both leaves.
    check(done.size() + 2 == size_t(Op::less) + 1, "an example of every operation");
    check(!calculate(make(Op::divide, 32, {input(0), number(0)}), {1}), "division by zero");
    const Term nested = make(
        Op::subtract, 32,
        {make(Op::multiply, 32, {input(0), number(5)}),
         make(Op::shift_left, 32, {make(Op::bit_and, 32, {input(1), input(0)}), number(1, 8)})});
    check(calculate(nested, {7, 3}) == 35 - 6u, "a term with several operations");
    check(to_text(nested, {"x", "y"}) == "(x * 5) - ((y & x) << 1)",
          "the text of a term, which is " + to_text(nested, {"x", "y"}));
    for (const Term &wrong :
         {input(2), number(0, 0), number(0, 65), make(Op::add, 32, {input(0)}),
          make(Op::add, 32, {input(0), input(1, 16)}), make(Op::low, 32, {input(0, 16)}),
          make(Op::zero_extend, 8, {input(0, 16)}), make(Op::bit_not, 32, {input(0), input(1)}),
          make(Op::add, 64, {input(0), input(1)}), Term{Op::number, 32, 0, {number(1)}}})
        check(!refusal([&] { check_term(wrong, 2); }).empty(),
              "refuses a wrong term: " + std::string(name_of(wrong.op)));
    Term deep = input(0), wide = input(0);
    for (size_t depth = 0; depth <= Term::most_depth; ++depth)
        deep = make(Op::bit_not, 32, {std::move(deep)});
    check(!refusal([&] { check_term(deep, 1); }).empty(), "refuses a deep term");
    for (size_t depth = 0; depth < 11; ++depth)
        wide = make(Op::add, 32, {wide, wide});
    check(!refusal([&] { check_term(wide, 1); }).empty(), "refuses a long term");
}

// ---- Files ----

std::string read_text(const std::string &path)
{
    return MappedFile::open(std::filesystem::u8path(path))->bytes().text();
}

void test_files(const std::string &folder)
{
    const ClaimFile file = read_claim_file(read_text(folder + "/pair-claims.json"));
    const std::string written = describe_claims(file).json();
    check(describe_claims(read_claim_file(written)).json() == written,
          "a file with claims that is written again is the same");
    check(file.program.name == "pair" && file.program.base == 0x200000 && file.program.digest,
          "the program of claims");
    const Claim &first = file.claims.front();
    check(file.claims.size() == 24 && first.kind == What::flow && first.address == 0x2012e0u &&
              first.values == std::vector<uint64_t>{0x2012d0} && first.has_addresses &&
              first.basis == Claim::Basis::proof && first.detail == "the loop never ends",
          "a claim from a file");
    const auto read = [&](const std::string &claim, const std::string &program = "")
    {
        return read_claim_file(
            "{\"claim_schema\":1,\"program\":{\"architectures\":\"x86-64\",\"base\":1,\"size\":2" +
            program + "},\"more\":1,\"claims\":[" + claim + "]}");
    };
    const std::string place = "\"address\":16";
    const ClaimFile code = read("{\"kind\":\"no-return\"," + place + ",\"code\":\"7f ?? 0A..\"}");
    const DatabaseCode &bytes = code.claims.front().code.value();
    check(bytes.bytes.size() == 4 && bytes.bytes[0] == 0x7f && bytes.bytes[2] == 0x0a &&
              bytes.is_known == std::vector<bool>{true, false, true, true} &&
              bytes.is_fixed == std::vector<bool>{false, false, false, true},
          "code with bytes that are not compared");
    check(describe_claims(code).json().find("\"7f ?? 0a ..\"") != std::string::npos,
          "code is written as it is read");
    const std::string wrong[] = {
        "{}",
        "{\"kind\":\"other\"," + place + "}",
        "{\"kind\":\"no-return\"}",
        "{\"kind\":\"no-return\"," + place + ",\"more\":1}",
        "{\"kind\":\"no-return\"," + place + ",\"basis\":\"hope\"}",
        "{\"kind\":\"no-return\"," + place + ",\"code\":\"7\"}",
        "{\"kind\":\"no-return\"," + place + ",\"code\":\"zz\"}",
        "{\"kind\":\"flow\"," + place + "}",
        "{\"kind\":\"value\"," + place + ",\"values\":1}",
        "{\"kind\":\"value\"," + place + ",\"of\":\"eax\"}",
        "{\"kind\":\"memory\"," + place + "}",
        "{\"kind\":\"memory\"," + place + ",\"bytes\":\"123\"}",
        "{\"kind\":\"text\"," + place + ",\"text\":\"\"}",
        "{\"kind\":\"unreached\"," + place + ",\"last\":15}",
        "{\"kind\":\"equal\"," + place + ",\"of\":\"eax\"}",
        "{\"kind\":\"equal\"," + place +
            ",\"of\":\"eax\",\"term\":{\"op\":\"input\",\"bits\":32,\"input\":0}}",
        "{\"kind\":\"equal\"," + place + ",\"of\":\"eax\",\"term\":{\"op\":\"plus\",\"bits\":32}}",
        "{\"kind\":\"equal\"," + place +
            ",\"of\":\"eax\",\"term\":{\"op\":\"number\",\"bits\":300,\"value\":1}}",
    };
    for (const std::string &claim : wrong)
        check(refusal([&] { read(claim); }).rfind("claim 0: ", 0) == 0,
              "refuses the claim " + claim);
    std::string deep = "{\"op\":\"number\",\"bits\":32,\"value\":1}";
    for (size_t depth = 0; depth < 2 * Term::most_depth; ++depth)
        deep = "{\"op\":\"not\",\"bits\":32,\"operands\":[" + deep + "]}";
    check(!refusal(
               [&]
               { read("{\"kind\":\"equal\"," + place + ",\"of\":\"eax\",\"term\":" + deep + "}"); })
               .empty(),
          "refuses a term that is too deep");
    for (const char *const program : {",\"digest\":\"12\"", ",\"format\":\"x\"", ",\"more\":1"})
        check(!refusal([&] { read("", program); }).empty(),
              std::string("refuses a program with ") + program);
    for (const char *const text :
         {"", "[]", "{}", "{\"claim_schema\":2,\"program\":{},\"claims\":[]}",
          "{\"claim_schema\":1,\"claims\":[]}",
          "{\"claim_schema\":1,\"program\":{},\"claims\":[]}"})
        check(!refusal([&] { read_claim_file(text); }).empty(),
              std::string("refuses the file ") + text);
}

// ---- Recordings of the fixture program ----

RecordedChecks compare(std::shared_ptr<const Store> store, const ClaimFile &file,
                       const Filter &scope = {}, MappingChoice choice = {}, uint32_t number = 0)
{
    RecordedChecks result;
    OpenTrace trace;
    trace.store = store;
    result.recording = std::make_shared<const LoadedRecording>(LoadedRecording{
        "", std::move(trace), std::nullopt, Mapping(*store, file.program, std::move(choice))});
    result.number = number;
    result.checks = check_claims(*result.recording, scope, file.claims);
    return result;
}

// What the pair of recordings has for each claim of the file.
struct Expected
{
    Verdict verdict;
    uint64_t agreeing, disagreeing;
    int64_t event;
};
constexpr Verdict agreed = Verdict::corroborated, denied = Verdict::disagreed,
                  open = Verdict::incomplete, other = Verdict::incomparable;

void compare_checks(const std::vector<ClaimCheck> &checks, const std::vector<Expected> &expected,
                    const std::string &name)
{
    if (!check(checks.size() == expected.size(), name + ": a result for each claim"))
        return;
    for (size_t at = 0; at < checks.size(); ++at)
    {
        const ClaimCheck &found = checks[at];
        const Expected &wanted = expected[at];
        check(
            found.verdict == wanted.verdict && found.agreeing == wanted.agreeing &&
                found.disagreeing == wanted.disagreeing &&
                int64_t(found.event.value_or(uint64_t(-1))) == wanted.event &&
                found.reason.empty() == (found.agreeing || found.disagreeing) && !found.is_limited,
            name + ": claim " + std::to_string(at) + " is " + name_of(found.verdict) + " with " +
                std::to_string(found.agreeing) + '/' + std::to_string(found.disagreeing) + " at " +
                std::to_string(int64_t(found.event.value_or(uint64_t(-1)))) + ", " + found.reason);
    }
}

void test_pair(const std::string &folder)
{
    const ClaimFile file = read_claim_file(read_text(folder + "/pair-claims.json"));
    const auto open_pair = [&](const char *name)
    { return open_trace(std::filesystem::u8path(folder + '/' + name)).store; };
    // The arguments were "first text", "abc" and nothing.
    const auto a = open_pair("pair-a.rxt");
    const RecordedChecks first = compare(a, file, {}, {}, 1);
    compare_checks(
        first.checks,
        {{denied, 12, 3, 274}, {agreed, 3, 0, 69},  {agreed, 13, 0, 96}, {denied, 5, 8, 96},
         {agreed, 3, 0, 19},   {agreed, 3, 0, 247}, {agreed, 2, 0, 233}, {agreed, 3, 0, 66},
         {agreed, 3, 0, 256},  {agreed, 8, 0, 98},  {denied, 1, 7, 125}, {agreed, 15, 0, 251},
         {denied, 1, 1, 556},  {agreed, 1, 0, 525}, {denied, 0, 3, 348}, {open, 0, 0, -1},
         {denied, 0, 1, 553},  {open, 0, 0, -1},    {agreed, 1, 0, 2},   {denied, 0, 3, 18},
         {other, 0, 0, -1},    {other, 0, 0, -1},   {open, 0, 0, -1},    {other, 0, 0, -1}},
        "the first recording");
    // They were "another text", "abc", "de" and "fgh".
    const RecordedChecks second = compare(open_pair("pair-b.rxt"), file, {}, {}, 2);
    compare_checks(
        second.checks,
        {{denied, 16, 4, 117}, {denied, 3, 1, 77},  {agreed, 8, 0, 267}, {denied, 4, 4, 280},
         {agreed, 4, 0, 19},   {agreed, 4, 0, 90},  {agreed, 3, 0, 307}, {denied, 2, 2, 74},
         {agreed, 4, 0, 99},   {agreed, 4, 0, 282}, {denied, 2, 2, 282}, {agreed, 20, 0, 94},
         {agreed, 1, 0, 311},  {agreed, 1, 0, 380}, {denied, 0, 4, 203}, {agreed, 1, 0, 66},
         {open, 0, 0, -1},     {open, 0, 0, -1},    {agreed, 1, 0, 2},   {denied, 0, 4, 18},
         {other, 0, 0, -1},    {other, 0, 0, -1},   {open, 0, 0, -1},    {other, 0, 0, -1}},
        "the second recording");
    const ClaimCheck &term = first.checks[10];
    check(term.value && term.value->number() == 0x479 && term.expected == 0x3aeu &&
              term.inputs == std::vector<uint64_t>{0xcf, 0x72},
          "what a term was calculated from");
    check(first.checks[0].address == 0x2012e2u && first.checks[5].address == 0x2023b0u &&
              !first.checks[4].address && first.checks[14].text == "text first text 1\n",
          "what was observed");

    // Both of them together.
    ChosenClaims claims;
    ClaimOrder order;
    order.limit = 100;
    for (const Claim &claim : file.claims)
    {
        claims.numbers.push_back(claims.numbers.size());
        claims.claims.push_back(claim);
        order.texts.push_back(describe(claim));
    }
    const std::vector<RecordedChecks> both = {first, second};
    check(join_verdicts(both, 1) == denied && join_verdicts(both, 15) == agreed &&
              join_verdicts(both, 17) == open && join_verdicts(both, 23) == other,
          "one recording is enough to refute a claim");
    // The seventh claim has a proof, and another analysis says the second and the third one.
    const auto standing = [&](size_t claim)
    { return find_standing(file.claims[claim], both, claim); };
    check(standing(0) == Standing::contradicted && standing(6) == Standing::proven &&
              standing(2) == Standing::consensus && standing(15) == Standing::observed &&
              standing(17) == Standing::unknown && standing(20) == Standing::proven,
          "agreeing recordings do not prove a claim");
    const StateReport report = describe_checks(claims, both, order);
    const auto fact = [&](const char *name) { return *report.facts.find(name)->get_number(); };
    check(fact("disagreed") == 9 && fact("corroborated") == 10 && fact("incomplete") == 2 &&
              fact("incomparable") == 3 && fact("count") == 24 && report.table.rows.size() == 24,
          "how many claims have each result: " + report.facts.json());
    for (const Value &row : report.table.rows)
        for (const std::string &column : report.table.columns)
            check(row.find(column), "every row has the column " + column);
    const Value &refuted = report.table.rows[1];
    check(*refuted.find("recording")->get_number() == 2 &&
              *refuted.find("event")->get_number() == 77 &&
              *refuted.find("recordings_applicable")->get_number() == 2 &&
              *refuted.find("recordings_agreeing")->get_number() == 1 &&
              *refuted.find("recordings_disagreeing")->get_number() == 1 &&
              *refuted.find("database_observed")->get_text() == "0x201298" &&
              *refuted.find("says")->get_text() == "always goes on at 0x201285",
          "a row has the recording that refutes the claim: " + refuted.json());
    order.verdicts = {denied};
    order.from = 2;
    order.limit = 3;
    const StateReport part = describe_checks(claims, both, order);
    check(part.table.rows.size() == 3 && *part.facts.find("count")->get_number() == 9 &&
              *part.facts.find("incomplete")->get_number() == 2 &&
              *part.table.rows.front().find("claim")->get_number() == 3 &&
              *part.table.next.get_number() == 5,
          "a part of the refuted claims");

    // The first argument only.
    Filter scope;
    scope.end = 350;
    const std::vector<ClaimCheck> begin = compare(a, file, scope).checks;
    check(begin[0].agreeing == 4 && begin[0].disagreeing == 1 && begin[11].agreeing == 5 &&
              begin[16].verdict == open && begin[13].verdict == denied,
          "claims about a part of the recording");
    ClaimFile stranger = file;
    stranger.program.digest->front() ^= 1;
    stranger.program.identity.clear();
    const std::vector<ClaimCheck> strange = compare(a, stranger).checks;
    check(std::all_of(strange.begin(), strange.end(), [](const ClaimCheck &entry)
                      { return entry.verdict == other && !entry.reason.empty(); }),
          "another program cannot be compared");
    const auto choose = [&](const ClaimChoice &choice)
    { return choose_claims(file.claims, choice).numbers; };
    check(choose({{What::text, What::no_return}, {}}) == std::vector<size_t>{13, 14, 15, 18, 19} &&
              choose({{}, {{0x2023a1, 0x2023b0}, {0x2012e0, 0x2012e0}}}) ==
                  std::vector<size_t>{0, 13, 14} &&
              choose({}).size() == 24,
          "chosen claims");
}

// ---- Random programs ----

constexpr uint64_t image_size = 0x1000, database_base = 0x400000;
constexpr const char *names[] = {"rax", "rcx", "rdx", "rbx"};
constexpr size_t register_count = std::size(names);
// Where the code of the image and its data are. Every instruction has four bytes.
constexpr uint64_t code_count = 16, data_offset = 0x800, data_size = 32;

using Registers = std::array<std::optional<uint64_t>, register_count>;
struct Read
{
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    // Whether the recording has them.
    bool is_known = true;
};
// Everything about an instruction, as it happened.
struct Step
{
    uint64_t event = 0, context = 0, address = 0, base = 0;
    uint8_t code = 0;
    Registers before, after;
    std::optional<Read> read;
    std::optional<uint64_t> next;
};
struct Program
{
    std::shared_ptr<const Store> store;
    std::vector<Step> steps;
};

rxt::Config make_config(uint32_t chunk_instructions)
{
    rxt::Config config;
    config.architecture.isa = rxt::Isa::x86_64;
    for (const char *const name : names)
        config.architecture.add(name, rxt::RegisterClass::scalar, 64);
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::registers, Capability::reads,
          Capability::writes, Capability::lifecycle, Capability::modules, Capability::transitions})
        config.capabilities |= uint64_t(capability);
    config.chunk_instructions = chunk_instructions;
    return config;
}

class Runner
{
  public:
    Runner(uint64_t seed, size_t steps)
        : random_{seed}, file_([this](Bytes bytes)
                               { memory_->insert(memory_->end(), bytes.begin(), bytes.end()); },
                               make_config(uint32_t(4 + random_.below(60)))),
          lane_(file_, "", 1)
    {
        Output process;
        process.varint(uint64_t(9));
        process.varint(uint64_t(1));
        lane_.system_event(rxt::system_code::process, std::move(process));
        load();
        while (program_.steps.size() < steps)
        {
            if (!random_.below(12))
                happen();
            step();
        }
        lane_.finish(rxt::EndReason::guest_exit, "", 0);
        file_.finish();
        program_.store = std::make_shared<Store>(memory_, Bytes{memory_->data(), memory_->size()});
    }
    Program take() { return std::move(program_); }

  private:
    void load()
    {
        if (image_)
        {
            Output old;
            old.varint(image_);
            lane_.system_event(rxt::system_code::unloaded, std::move(old));
        }
        base_ = 0x550000000000 + image_size * random_.below(3);
        const std::string identity = "program";
        Output module;
        for (const uint64_t value : {++image_, base_, image_size, uint64_t(0), uint64_t(1),
                                     uint64_t(rxt::ImageFormat::elf), uint64_t(identity.size())})
            module.varint(value);
        module.raw({identity.data(), identity.size()});
        module.varint(uint64_t(0));
        module.text("/bin/program");
        lane_.system_event(rxt::system_code::loaded, std::move(module));
        for (uint8_t &byte : data_)
            byte = uint8_t(random_.below(3));
    }

    void happen()
    {
        switch (random_.below(6))
        {
        case 0:
            load();
            return;
        case 1:
            lane_.gap(3);
            // Nobody knows where the instructions in front of it went.
            last_.clear();
            return;
        case 2:
            lane_.forget_registers();
            registers_[context_] = {};
            return;
        default:
            context_ = 1 + random_.below(3);
            lane_.switch_to(context_);
        }
    }

    void step()
    {
        Step step;
        step.event = lane_.instructions();
        step.context = context_;
        step.base = base_;
        // Often the one behind the instruction before it.
        uint64_t &place = places_[context_];
        place = random_.below(4) ? (place + 1) % code_count : random_.below(code_count);
        const bool is_outside = !random_.below(15);
        step.address = is_outside ? 0x1000 + 4 * place : base_ + 4 * place;
        step.code = !random_.below(12);
        Registers &registers = registers_[context_];
        step.before = registers;
        if (place % 4 == 1)
            read(step);
        change(step, place);
        step.after = registers;
        const uint8_t bytes[] = {0x90, uint8_t(place), step.code, 0x90};
        lane_.instruction(lane_.site(step.address, 64, {bytes, sizeof(bytes)}));
        if (const auto before = last_.find(context_); before != last_.end())
            program_.steps[before->second].next = step.address;
        last_[context_] = program_.steps.size();
        program_.steps.push_back(std::move(step));
    }

    void read(Step &step)
    {
        const uint64_t size = 1 + random_.below(4), offset = random_.below(data_size - size + 1);
        Read &read = step.read.emplace();
        read.address = base_ + data_offset + offset;
        read.bytes = {data_.begin() + ptrdiff_t(offset), data_.begin() + ptrdiff_t(offset + size)};
        read.is_known = random_.below(10);
        uint64_t value = 0;
        for (size_t at = 0; at < size; ++at)
            value |= uint64_t(read.bytes[at]) << 8 * at;
        if (read.is_known)
            lane_.access(false, read.address, unsigned(size), value);
        else
            lane_.unknown_access(false, read.address, size);
    }

    void set(uint16_t cell, uint64_t value)
    {
        lane_.change(cell, value);
        registers_[context_][cell] = value;
    }
    // Some instructions calculate something, and are wrong now and then.
    void change(const Step &step, uint64_t place)
    {
        const Registers &before = step.before;
        if (place % 4 == 2 && before[1] && before[2])
            set(0, *before[1] + 2 * *before[2] + !random_.below(20));
        else if (place % 4 == 3)
            set(3, base_ + 4 * random_.below(3));
        else if (random_.below(3))
            set(uint16_t(1 + random_.below(2)), random_.below(4) - 1);
    }

    Random random_;
    const std::shared_ptr<std::vector<uint8_t>> memory_ = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file_;
    rxt::LaneWriter lane_;
    Program program_;
    uint64_t base_ = 0, image_ = 0, context_ = 1;
    std::array<uint8_t, data_size> data_{};
    std::map<uint64_t, Registers> registers_;
    std::map<uint64_t, uint64_t> places_;
    // The last instruction of each context whose next one is not known yet.
    std::map<uint64_t, size_t> last_;
};

DatabaseCode code_of(uint64_t place)
{
    // The second variant is code that was changed.
    return {{0x90, uint8_t(place), 0, 0x90}, {true, true, true, true}, {}};
}

Claim random_claim(Random &random)
{
    Claim claim;
    claim.kind = What(random.below(6));
    if (claim.kind == What::text)
        claim.kind = What::equal;
    const uint64_t place = random.below(code_count);
    claim.address = database_base + 4 * place;
    if (random.below(3))
        claim.code = code_of(place);
    const auto random_address = [&]
    { return database_base + 4 * (random.below(3) ? random.below(3) : random.below(code_count)); };
    switch (claim.kind)
    {
    case What::flow:
        claim.has_addresses = true;
        claim.values.push_back(database_base + 4 * ((place + 1) % code_count));
        for (uint64_t count = random.below(4); count; --count)
            claim.values.push_back(random_address());
        break;
    case What::value:
    {
        const char *const places[] = {"eax", "rax:after", "ecx", "dl:after", "rbx:after", "read"};
        claim.place = places[random.below(std::size(places))];
        claim.has_addresses = claim.place == "rbx:after" && random.below(4);
        for (uint64_t count = 1 + random.below(3); count; --count)
            claim.values.push_back(claim.has_addresses ? random_address() : random.below(4) - 1);
        if (random.below(3) == 0)
            claim.mask = random.below(4);
        break;
    }
    case What::equal:
    {
        claim.place = random.below(4) ? "rax:after" : "eax:after";
        const uint8_t bits = claim.place == "rax:after" ? 64 : 32;
        // Sometimes from an instruction in front of it.
        for (const char *const name : {"rcx", "rdx"})
        {
            const uint64_t from = place - (random.below(4) ? 0 : random.below(place + 1));
            claim.inputs.push_back({name, database_base + 4 * from, std::nullopt, name});
            if (random.below(3))
                claim.inputs.back().code = code_of(from);
        }
        claim.term =
            make(Op::add, bits,
                 {input(0, bits), make(Op::shift_left, bits, {input(1, bits), number(1, 8)})});
        break;
    }
    case What::memory:
        claim.address =
            database_base + data_offset + random.below(data_size) - (random.below(9) ? 0 : 4);
        claim.code.reset();
        for (uint64_t count = 1 + random.below(random.below(2) ? 2 : 6); count; --count)
            claim.bytes.push_back(uint8_t(random.below(3)));
        break;
    default:
        claim.kind = What::unreached;
        claim.last = *claim.address + random.below(6);
    }
    return claim;
}

struct Model
{
    ClaimCheck check;

    void add(bool agrees, uint64_t event)
    {
        ++(agrees ? check.agreeing : check.disagreeing);
        std::optional<uint64_t> &first = agrees ? agreeing : disagreeing;
        first = first.value_or(event);
    }
    std::optional<uint64_t> event() const { return disagreeing ? disagreeing : agreeing; }

    std::optional<uint64_t> agreeing, disagreeing;
};

// A register at an instruction, by the name of the place.
std::optional<uint64_t> read_register(const Step &step, const std::string &place)
{
    const bool is_after = place.find(":after") != std::string::npos;
    const std::string name = place.substr(0, place.find(':'));
    const size_t cell = name.find("ax") != std::string::npos   ? 0
                        : name.find("cx") != std::string::npos ? 1
                        : name[0] == 'd' || name == "rdx"      ? 2
                                                               : 3;
    const std::optional<uint64_t> value = (is_after ? step.after : step.before)[cell];
    const uint64_t mask = name[0] == 'r' ? ~uint64_t(0) : name[0] == 'e' ? 0xffffffff : 0xff;
    return value ? std::optional<uint64_t>(*value & mask) : std::nullopt;
}

bool is_at(const Step &step, uint64_t database_address)
{
    return step.address - step.base == database_address - database_base;
}

bool has_other_code(const Step &step, const std::optional<DatabaseCode> &code)
{
    return code && step.code != 0;
}

void model_value(const Claim &claim, const Step &step, Model &model)
{
    std::optional<uint64_t> value;
    if (claim.kind == What::flow)
        value = step.next;
    else if (claim.place != "read")
        value = read_register(step, claim.place);
    else if (!step.read)
    {
        ++model.check.absent;
        return;
    }
    else if (step.read->is_known)
    {
        value = 0;
        for (size_t at = step.read->bytes.size(); at-- > 0;)
            value = *value << 8 | step.read->bytes[at];
    }
    if (!value)
    {
        ++model.check.unknown;
        return;
    }
    bool agrees = false;
    for (const uint64_t wanted : claim.values)
    {
        const uint64_t mask = claim.mask.value_or(~uint64_t(0));
        const bool is_inside = *value - step.base < image_size;
        const uint64_t compared = claim.has_addresses ? *value - step.base + database_base : *value;
        agrees |= (is_inside || !claim.has_addresses) && (compared & mask) == (wanted & mask);
    }
    model.add(agrees, step.event);
}

// Where the last instruction of a context that has an input is.
using LastInputs = std::map<uint64_t, std::array<std::optional<uint64_t>, 2>>;
void model_term(const Claim &claim, const Step &step, LastInputs &contexts, Model &model)
{
    auto &inputs = contexts[step.context];
    for (size_t at = 0; at < 2; ++at)
        if (is_at(step, claim.inputs[at].address))
            inputs[at] = has_other_code(step, claim.inputs[at].code)
                             ? std::nullopt
                             : read_register(step, claim.inputs[at].place);
    if (!is_at(step, *claim.address))
        return;
    const std::optional<uint64_t> result = read_register(step, claim.place);
    if (has_other_code(step, claim.code))
        ++model.check.other_code;
    else if (!result || !inputs[0] || !inputs[1])
        ++model.check.unknown;
    else
    {
        const uint64_t mask = claim.term.bits == 64 ? ~uint64_t(0) : 0xffffffff;
        model.add(!((*result ^ (*inputs[0] + 2 * *inputs[1])) & mask), step.event);
    }
    inputs = {};
}

void model_memory(const Claim &claim, const Step &step, Model &model)
{
    if (!step.read)
        return;
    bool is_used = false, agrees = true;
    for (size_t at = 0; at < step.read->bytes.size(); ++at)
    {
        const uint64_t offset =
            step.read->address + at - step.base - (*claim.address - database_base);
        if (offset >= claim.bytes.size())
            continue;
        is_used = true;
        agrees &= step.read->bytes[at] == claim.bytes[size_t(offset)];
    }
    if (is_used && !step.read->is_known)
        ++model.check.unknown;
    else if (is_used)
        model.add(agrees, step.event);
}

Model find_expected(const Program &program, const Filter &scope, const Claim &claim)
{
    Model model;
    LastInputs inputs;
    for (const Step &step : program.steps)
    {
        if (step.event < scope.begin || step.event >= scope.end ||
            (scope.context && step.context != *scope.context))
            continue;
        // Libraries can read the memory of the program, too.
        if (claim.kind == What::memory)
            model_memory(claim, step, model);
        else if (step.address - step.base >= image_size)
            continue;
        else if (claim.kind == What::equal)
            model_term(claim, step, inputs, model);
        else if (claim.kind == What::unreached)
        {
            const uint64_t address = step.address - step.base + database_base;
            if (address < *claim.address || address > claim.last)
                continue;
            if (address == *claim.address && has_other_code(step, claim.code))
                ++model.check.other_code;
            else
                model.add(false, step.event);
        }
        else if (!is_at(step, *claim.address))
            continue;
        else if (has_other_code(step, claim.code))
            ++model.check.other_code;
        else
            model_value(claim, step, model);
    }
    return model;
}

// How often each kind of claim had each verdict, so that the test tests something.
std::map<std::pair<What, Verdict>, size_t> seen;

void test_program(uint64_t seed)
{
    Random random{seed * 1000003};
    const Program program = Runner(random.next(), 20 + random.below(400)).take();
    ClaimFile file;
    file.program.format = rxt::ImageFormat::elf;
    const std::string identity = "program";
    file.program.identity = {identity.begin(), identity.end()};
    file.program.isas = {rxt::Isa::x86_64};
    file.program.base = database_base;
    file.program.size = image_size;
    for (size_t count = 0; count < 40; ++count)
        file.claims.push_back(random_claim(random));
    Filter scope;
    if (!random.below(3))
    {
        scope.begin = random.below(program.steps.size());
        scope.end = scope.begin + 1 + random.below(program.steps.size() - scope.begin);
    }
    if (!random.below(3))
        scope.context = 1 + random.below(3);
    const std::vector<ClaimCheck> checks = compare(program.store, file, scope).checks;
    for (size_t number = 0; number < checks.size(); ++number)
    {
        const Claim &claim = file.claims[number];
        const ClaimCheck &found = checks[number];
        const Model model = find_expected(program, scope, claim);
        const ClaimCheck &wanted = model.check;
        const Verdict verdict = model.disagreeing                 ? denied
                                : model.agreeing                  ? agreed
                                : wanted.unknown || wanted.absent ? open
                                : wanted.other_code               ? other
                                                                  : open;
        ++seen[{claim.kind, verdict}];
        const auto counts = [](const ClaimCheck &entry)
        {
            return std::to_string(entry.agreeing) + '/' + std::to_string(entry.disagreeing) + '/' +
                   std::to_string(entry.unknown) + '/' + std::to_string(entry.absent) + '/' +
                   std::to_string(entry.other_code);
        };
        check(counts(found) == counts(wanted) && found.verdict == verdict &&
                  found.event == model.event() && !found.is_limited,
              "program " + std::to_string(seed) + ", claim " + std::to_string(number) + " (" +
                  describe(claim) + " at " + std::to_string(*claim.address) +
                  "): " + name_of(found.verdict) + ' ' + counts(found) + " at " +
                  std::to_string(int64_t(found.event.value_or(uint64_t(-1)))) + " instead of " +
                  name_of(verdict) + ' ' + counts(wanted) + " at " +
                  std::to_string(int64_t(model.event().value_or(uint64_t(-1)))));
    }
}

// A program at 0x10000 with the identity "p".
void load_program(rxt::LaneWriter &lane)
{
    Output module;
    for (const uint64_t value : {uint64_t(0), uint64_t(0x10000), image_size, uint64_t(0),
                                 uint64_t(1), uint64_t(rxt::ImageFormat::elf), uint64_t(1)})
        module.varint(value);
    module.raw({"p", 1});
    module.varint(uint64_t(0));
    module.text("/bin/program");
    lane.system_event(rxt::system_code::loaded, std::move(module));
}

// More different values than are counted.
void test_many_values()
{
    const std::shared_ptr<std::vector<uint8_t>> memory = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file([&](Bytes bytes)
                              { memory->insert(memory->end(), bytes.begin(), bytes.end()); },
                              make_config(50000));
    rxt::LaneWriter lane(file, "", 1);
    load_program(lane);
    constexpr uint64_t count = 150000;
    const uint8_t code[] = {0x90};
    for (uint64_t event = 0; event < count; ++event)
    {
        lane.change(0, event);
        lane.change(1, 2 * event + (event == 140000));
        lane.instruction(lane.site(0x10000, 64, {code, 1}));
    }
    lane.finish(rxt::EndReason::guest_exit, "", 0);
    file.finish();
    ClaimFile claims;
    claims.program.identity = {'p'};
    claims.program.isas = {rxt::Isa::x86_64};
    claims.program.size = image_size;
    const auto add = [&](What kind, const char *place) -> Claim &
    {
        Claim &claim = claims.claims.emplace_back();
        claim.kind = kind;
        claim.address = 0;
        claim.place = place;
        return claim;
    };
    // Always, until the event 100000, and until a result that is not twice the input.
    Claim &always = add(What::value, "rax:after");
    always.values = {0};
    always.mask = 0xff000000;
    Claim &soon = add(What::value, "rax:after");
    soon.values = {0, 0x10000};
    soon.mask = 0xfffe0000 | 0x10000;
    Claim &twice = add(What::equal, "rcx:after");
    twice.inputs.push_back({"x", 0, std::nullopt, "rax:after"});
    twice.term = make(Op::add, 64, {input(0, 64), input(0, 64)});
    const std::vector<ClaimCheck> checks =
        compare(std::make_shared<Store>(memory, Bytes{memory->data(), memory->size()}), claims)
            .checks;
    check(checks[0].verdict == agreed && checks[0].agreeing == count && !checks[0].is_limited &&
              checks[0].event == 0u,
          "many different values that all agree");
    check(checks[1].verdict == denied && checks[1].disagreeing == 1 && checks[1].is_limited &&
              checks[1].event == 0x20000u,
          "the first of many different values that disagrees");
    check(checks[2].verdict == agreed && checks[2].agreeing == 65536 && checks[2].is_limited,
          "a term is only calculated for the first executions");
    Filter late;
    late.begin = 130000;
    const ClaimCheck wrong =
        compare(std::make_shared<Store>(memory, Bytes{memory->data(), memory->size()}), claims,
                late)
            .checks[2];
    check(wrong.verdict == denied && wrong.agreeing == count - 130001 && wrong.disagreeing == 1 &&
              wrong.event == 140000u && wrong.expected == 280000u && !wrong.is_limited,
          "a result that is not what the term has");
}

// Calls that come back, that seem to, and that do not.
void test_calls()
{
    const std::shared_ptr<std::vector<uint8_t>> memory = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file([&](Bytes bytes)
                              { memory->insert(memory->end(), bytes.begin(), bytes.end()); },
                              make_config(100));
    rxt::LaneWriter lane(file, "", 1);
    const auto happen = [&](uint64_t code, std::initializer_list<uint64_t> numbers)
    {
        Output event;
        for (const uint64_t number : numbers)
            event.varint(number);
        lane.system_event(code, std::move(event));
    };
    happen(rxt::system_code::process, {9, 1});
    load_program(lane);
    const auto step = [&](uint64_t address, const std::vector<uint8_t> &code)
    { lane.instruction(lane.site(0x10000 + address, 64, {code.data(), code.size()})); };
    // The first function jumps back, and the second one returns. The program ends in the third.
    step(0x0, {0xe8, 0xfb, 0, 0, 0});
    step(0x100, {0xff, 0xe1});
    step(0x5, {0xe8, 0xf7, 0, 0, 0});
    step(0x101, {0xc3});
    step(0xa, {0xe8, 0xf3, 0, 0, 0});
    step(0x102, {0x90});
    happen(rxt::system_code::process_ended, {9, 1, 0});
    lane.finish(rxt::EndReason::guest_exit, "", 0);
    file.finish();
    ClaimFile claims;
    claims.program.identity = {'p'};
    claims.program.isas = {rxt::Isa::x86_64};
    claims.program.size = image_size;
    for (const uint64_t address : {0x0, 0x5, 0xa})
    {
        Claim &claim = claims.claims.emplace_back();
        claim.kind = What::no_return;
        claim.address = address;
    }
    const std::vector<ClaimCheck> checks =
        compare(std::make_shared<Store>(memory, Bytes{memory->data(), memory->size()}), claims)
            .checks;
    compare_checks(checks, {{open, 0, 0, -1}, {denied, 0, 1, 2}, {agreed, 1, 0, 4}},
                   "calls and their ends");
    check(checks[0].unknown == 1 && !checks[0].reason.empty(), "a jump can lead anywhere");
}
} // namespace

// The first argument is the folder with fixtures. Two more choose other random programs.
int main(int argc, char **argv)
{
    if (argc != 2 && argc != 4)
        return 2;
    const std::string folder = argv[1];
    const uint64_t first = argc == 4 ? std::stoull(argv[2]) : 1;
    const uint64_t count = argc == 4 ? std::stoull(argv[3]) : 300;
    try
    {
        test_terms();
        test_files(folder);
        test_pair(folder);
        test_many_values();
        test_calls();
        for (uint64_t seed = first; seed < first + count; ++seed)
            test_program(seed);
        for (const What kind :
             {What::flow, What::value, What::equal, What::memory, What::unreached})
            for (const Verdict verdict : {denied, agreed, open, other})
                if (count >= 300 && !(kind == What::unreached && verdict == agreed) &&
                    !(kind == What::memory && verdict == other))
                    check(seen[{kind, verdict}] >= 5,
                          std::string("random claims about ") + name_of(kind) + " were " +
                              name_of(verdict) + ' ' + std::to_string(seen[{kind, verdict}]) +
                              " times");
    }
    catch (const std::exception &error)
    {
        check(false, std::string("unexpected error: ") + error.what());
    }
    if (failures)
        std::fprintf(stderr, "%d failures\n", failures);
    return failures != 0;
}
