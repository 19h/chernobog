#include "claims.hpp"
#include "program_report.hpp"
#include "sha256.hpp"
#include "state.hpp"
#include "value_text.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// Outside of this namespace, `Kind` is one of events.
using What = Claim::Kind;
using Basis = Claim::Basis;

// In the order of the enumerations.
constexpr const char *kind_names[] = {"flow", "value",     "equal",    "memory",
                                      "text", "unreached", "no-return"};
constexpr const char *basis_names[] = {"proof", "analysis", "observation"};
// Bytes of code that the loader changes, and those that the database does not have.
constexpr const char *fixed_byte = "..", *missing_byte = "??";

template <size_t count>
std::optional<size_t> find_name(const char *const (&names)[count], const std::string &name)
{
    for (size_t at = 0; at < count; ++at)
        if (name == names[at])
            return at;
    return std::nullopt;
}

[[noreturn]] void refuse(const std::string &message)
{
    throw std::invalid_argument("a claim " + message);
}

// ---- Writing ----

Value describe_code(const DatabaseCode &code)
{
    std::string text;
    for (size_t at = 0; at < code.bytes.size(); ++at)
    {
        const bool is_fixed = at < code.is_fixed.size() && code.is_fixed[at];
        text += at ? " " : "";
        text += !code.is_known[at] ? missing_byte
                : is_fixed         ? fixed_byte
                                   : to_hex({&code.bytes[at], 1});
    }
    return Value::text(std::move(text));
}

Value describe_term(const Term &term)
{
    Value value = Value::object();
    value.set("op", Value::text(name_of(term.op)));
    value.set("bits", Value::number(term.bits));
    if (term.op == Term::Op::number)
        value.set("value", Value::address(term.value));
    else if (term.op == Term::Op::input)
        value.set("input", Value::number(term.value));
    else
    {
        Value operands = Value::list();
        for (const Term &operand : term.of)
            operands.push(describe_term(operand));
        value.set("operands", std::move(operands));
    }
    return value;
}

// Only what the kind of claim has.
Value describe_claim(const Claim &claim)
{
    Value value = Value::object();
    value.set("kind", Value::text(name_of(claim.kind)));
    if (claim.address)
        value.set("address", Value::address(*claim.address));
    if (claim.code)
        value.set("code", describe_code(*claim.code));
    if (claim.function)
        value.set("function", Value::address(*claim.function));
    value.set("basis", Value::text(name_of(claim.basis)));
    if (!claim.source.empty())
        value.set("source", Value::text(claim.source));
    if (!claim.detail.empty())
        value.set("detail", Value::text(claim.detail));
    if (!claim.values.empty())
    {
        Value values = Value::list();
        for (const uint64_t entry : claim.values)
            values.push(Value::address(entry));
        value.set("values", std::move(values));
    }
    if (!claim.place.empty())
        value.set("of", Value::text(claim.place));
    if (claim.mask)
        value.set("mask", Value::address(*claim.mask));
    if (claim.kind == What::value && claim.has_addresses)
        value.set("addresses", Value::boolean(true));
    if (claim.kind == What::equal)
    {
        Value inputs = Value::list();
        for (const Claim::Input &input : claim.inputs)
        {
            Value entry = Value::object();
            entry.set("name", Value::text(input.name));
            entry.set("address", Value::address(input.address));
            if (input.code)
                entry.set("code", describe_code(*input.code));
            entry.set("of", Value::text(input.place));
            inputs.push(std::move(entry));
        }
        value.set("inputs", std::move(inputs));
        value.set("term", describe_term(claim.term));
    }
    if (!claim.bytes.empty())
        value.set("bytes", Value::bytes({claim.bytes.data(), claim.bytes.size()}));
    if (claim.kind == What::text)
        value.set("text", Value::text(claim.text));
    if (claim.kind == What::unreached)
        value.set("last", Value::address(claim.last));
    return value;
}

// ---- Reading ----

std::optional<DatabaseCode> read_code(Options &options)
{
    const std::optional<std::string> text = options.text("code");
    if (!text)
        return std::nullopt;
    DatabaseCode code;
    for (size_t at = 0; at < text->size();)
    {
        if ((*text)[at] == ' ')
        {
            ++at;
            continue;
        }
        const std::string part = text->substr(at, 2);
        const bool is_fixed = part == fixed_byte, is_missing = part == missing_byte;
        const auto byte = is_fixed || is_missing ? std::vector<uint8_t>(1) : from_hex(part);
        if (!byte || byte->size() != 1)
            refuse("has \"code\" that is not made of bytes in hexadecimal");
        code.bytes.push_back(byte->front());
        code.is_known.push_back(!is_missing);
        code.is_fixed.push_back(is_fixed);
        at += 2;
    }
    return code;
}

Term read_term(Options options, size_t depth = 0)
{
    if (depth > Term::most_depth)
        refuse("has a term that is too deep");
    const std::string name = options.text("op").value_or("");
    const std::optional<Term::Op> op = find_operation(name);
    if (!op)
        refuse("has a term with the unknown operation \"" + name + '"');
    Term term;
    term.op = *op;
    // Others are refused later.
    term.bits = uint8_t(std::min<uint64_t>(options.number("bits").value_or(0), 255));
    if (*op == Term::Op::number || *op == Term::Op::input)
    {
        const std::optional<uint64_t> value =
            options.number(*op == Term::Op::number ? "value" : "input");
        if (!value)
            refuse("has a term without its number");
        term.value = *value;
    }
    else
        for (Options &operand : options.objects("operands"))
            term.of.push_back(read_term(std::move(operand), depth + 1));
    options.finish();
    return term;
}

void read_inputs(Options &options, Claim &claim)
{
    for (Options &entry : options.objects("inputs"))
    {
        Claim::Input &input = claim.inputs.emplace_back();
        input.address = entry.number("address").value_or(*claim.address);
        input.code = read_code(entry);
        input.place = entry.text("of").value_or("");
        input.name = entry.text("name").value_or(input.place);
        if (input.place.empty())
            refuse("has an input without \"of\", which tells what has its value");
        entry.finish();
    }
    std::optional<Options> term = options.object("term");
    if (!term)
        refuse("needs a \"term\"");
    claim.term = read_term(std::move(*term));
    check_term(claim.term, claim.inputs.size());
}

// ---- Text for people ----

std::string address_name(uint64_t address, DatabaseReader *database)
{
    const std::string name = database ? database->name(address) : "";
    return name.empty() ? hexadecimal(address) : name;
}

std::string list_values(const Claim &claim, DatabaseReader *database)
{
    // More would hide the rest.
    constexpr size_t most = 8;
    std::string text;
    for (size_t at = 0; at < claim.values.size(); ++at)
    {
        if (at == most)
            return text + " or " + std::to_string(claim.values.size() - most) + " others";
        text += !at ? "" : at + 1 == claim.values.size() ? " or " : ", ";
        text += claim.has_addresses ? address_name(claim.values[at], database)
                                    : hexadecimal(claim.values[at]);
    }
    return text;
}
} // namespace

const char *name_of(Claim::Kind kind) { return kind_names[size_t(kind)]; }
const char *name_of(Claim::Basis basis) { return basis_names[size_t(basis)]; }

std::optional<Claim::Kind> find_claim_kind(const std::string &name)
{
    const std::optional<size_t> found = find_name(kind_names, name);
    return found ? std::optional<What>(What(*found)) : std::nullopt;
}

std::string describe(const Claim &claim, DatabaseReader *database)
{
    switch (claim.kind)
    {
    case What::flow:
        return "always goes on at " + list_values(claim, database);
    case What::value:
        return claim.place + (claim.mask ? " & " + hexadecimal(*claim.mask) : "") + " is always " +
               list_values(claim, database);
    case What::equal:
    {
        std::vector<std::string> names;
        for (const Claim::Input &input : claim.inputs)
            names.push_back(input.name);
        return claim.place + " is always " + to_text(claim.term, names);
    }
    case What::memory:
        return "reads always find the bytes " + to_hex({claim.bytes.data(), claim.bytes.size()});
    case What::text:
        return "has the text \"" + claim.text + '"';
    case What::unreached:
        return claim.last == claim.address ? "never runs"
                                           : "never runs, up to " + hexadecimal(claim.last);
    case What::no_return:
        return "never comes back";
    }
    return {};
}

ChosenClaims choose_claims(std::vector<Claim> claims, const ClaimChoice &choice)
{
    ChosenClaims chosen;
    for (size_t number = 0; number < claims.size(); ++number)
    {
        const Claim &claim = claims[number];
        const auto &kinds = choice.kinds;
        const bool is_kind =
            kinds.empty() || std::find(kinds.begin(), kinds.end(), claim.kind) != kinds.end();
        const bool is_place =
            choice.addresses.empty() ||
            (claim.address &&
             std::any_of(
                 choice.addresses.begin(), choice.addresses.end(), [&](const AddressRange &range)
                 { return range.first <= *claim.address && *claim.address <= range.last; }));
        if (!is_kind || !is_place)
            continue;
        chosen.numbers.push_back(number);
        chosen.claims.push_back(std::move(claims[number]));
    }
    return chosen;
}

Value describe_claims(const ClaimFile &file)
{
    Value claims = Value::list();
    for (const Claim &claim : file.claims)
        claims.push(describe_claim(claim));
    Value value = Value::object();
    value.set("claim_schema", Value::number(claim_schema));
    value.set("program", describe_program(file.program));
    value.set("claims", std::move(claims));
    return value;
}

Claim read_claim(Options &options)
{
    Claim claim;
    const std::string name = options.text("kind").value_or("");
    const std::optional<What> kind = find_claim_kind(name);
    if (!kind)
        refuse("has the unknown kind \"" + name + '"');
    claim.kind = *kind;
    if (const std::optional<std::string> basis = options.text("basis"))
    {
        const std::optional<size_t> found = find_name(basis_names, *basis);
        if (!found)
            refuse("has the unknown basis \"" + *basis + '"');
        claim.basis = Basis(*found);
    }
    claim.address = options.number("address");
    if (!claim.address && claim.kind != What::text)
        refuse("needs an \"address\"");
    claim.code = read_code(options);
    claim.function = options.number("function");
    claim.source = options.text("source").value_or("");
    claim.detail = options.text("detail").value_or("");
    switch (claim.kind)
    {
    case What::flow:
    case What::value:
        claim.values = options.numbers("values");
        claim.has_addresses = claim.kind == What::flow || options.flag("addresses");
        if (claim.values.empty())
            refuse("needs \"values\"");
        if (claim.kind == What::flow)
            break;
        claim.mask = options.number("mask");
        [[fallthrough]];
    case What::equal:
        claim.place = options.text("of").value_or("");
        if (claim.place.empty())
            refuse("needs \"of\", which tells what has the value");
        if (claim.kind == What::equal)
            read_inputs(options, claim);
        break;
    case What::memory:
    {
        const std::optional<std::vector<uint8_t>> bytes =
            from_hex(options.text("bytes").value_or(""));
        if (!bytes || bytes->empty() || bytes->size() > max_memory)
            refuse("needs \"bytes\" in hexadecimal");
        claim.bytes = *bytes;
        break;
    }
    case What::text:
        claim.text = options.text("text").value_or("");
        if (claim.text.empty())
            refuse("needs a \"text\"");
        break;
    case What::unreached:
        claim.last = options.number("last").value_or(*claim.address);
        if (claim.last < *claim.address)
            refuse("has a \"last\" address in front of its first one");
        break;
    case What::no_return:
        break;
    }
    options.finish();
    return claim;
}

ClaimFile read_claim_file(const std::string &json)
{
    Options options(json);
    const std::optional<uint64_t> schema = options.number("claim_schema");
    if (!schema)
        throw std::invalid_argument("this is no file with claims, which has a \"claim_schema\"");
    if (*schema != claim_schema)
        throw std::invalid_argument("the claims need another version of this program");
    // Other members are ignored, so that an answer of the plugin can be used as it is.
    std::optional<Options> program = options.object("program");
    if (!program)
        throw std::invalid_argument("\"program\" is missing, which the claims are about");
    ClaimFile file;
    file.program = read_program(*program);
    std::vector<Options> claims = options.objects("claims");
    for (size_t at = 0; at < claims.size(); ++at)
        try
        {
            file.claims.push_back(read_claim(claims[at]));
        }
        catch (const std::invalid_argument &error)
        {
            throw std::invalid_argument("claim " + std::to_string(at) + ": " + error.what());
        }
    return file;
}
} // namespace chernobog::trace
