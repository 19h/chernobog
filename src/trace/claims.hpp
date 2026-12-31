#pragma once
#include "options.hpp"
#include "program_code.hpp"
#include "terms.hpp"

// What somebody concludes about a program without looking at a recording. A claim is about
// all executions, so that a recording can refute it, but never prove it.
namespace chernobog::trace
{
// All addresses are those of the database.
struct Claim
{
    enum class Kind : uint8_t
    {
        // After the instruction, execution only goes on at one of `values`.
        flow,
        // `place` always has one of `values` at the instruction.
        value,
        // `place` always has the result of `term` at the instruction.
        equal,
        // Whenever something reads the memory at the address, it finds `bytes`.
        memory,
        // The program has `text`, at the address if there is one. With a function, it is there
        // when this function runs.
        text,
        // Nothing runs from the address up to `last`.
        unreached,
        // The call never comes back.
        no_return
    };
    // Why somebody claims it. This never depends on a recording.
    enum class Basis : uint8_t
    {
        // It was derived from the code by a procedure that excludes everything else, under
        // the assumptions of this procedure.
        proof,
        // An analysis takes it for true.
        analysis,
        // It was seen in another execution.
        observation
    };
    // What a term is calculated from: the value of a place at the last execution of an
    // instruction before the one that has the result. Both must be in the same block.
    struct Input
    {
        std::string name;
        uint64_t address = 0;
        std::optional<DatabaseCode> code;
        // As `parse_place` reads it.
        std::string place;
    };

    Kind kind = Kind::flow;
    Basis basis = Basis::analysis;
    // Only a text can lack it.
    std::optional<uint64_t> address;
    // What the database has at the instruction. Not compared when it is missing.
    std::optional<DatabaseCode> code;
    // The function that it belongs to.
    std::optional<uint64_t> function;
    // Which analysis says it, and more about that, for people.
    std::string source, detail;

    std::vector<uint64_t> values;
    std::string place;
    // Which bits of the value are compared.
    std::optional<uint64_t> mask;
    // Whether the values are addresses of the database.
    bool has_addresses = false;
    Term term;
    std::vector<Input> inputs;
    std::vector<uint8_t> bytes;
    std::string text;
    uint64_t last = 0;
    // Instructions of the function that rely on what is claimed about memory. Only known where
    // the claim was made.
    std::vector<uint64_t> uses;
};
const char *name_of(Claim::Kind kind);
const char *name_of(Claim::Basis basis);
std::optional<Claim::Kind> find_claim_kind(const std::string &name);
// What it says, for people. Addresses are numbers, unless the database has names.
std::string describe(const Claim &claim, DatabaseReader *database = nullptr);

struct ClaimCollection
{
    std::vector<Claim> claims;
    // Whether there were not too many of them.
    bool is_complete = true;
};

// Which claims are wanted. Everything is wanted where a list is empty.
struct ClaimChoice
{
    std::vector<Claim::Kind> kinds;
    // Of the database. One of them has the address of the claim.
    std::vector<AddressRange> addresses;
};
struct ChosenClaims
{
    std::vector<Claim> claims;
    // Positions in the list from which they were chosen.
    std::vector<size_t> numbers;
};
ChosenClaims choose_claims(std::vector<Claim> claims, const ClaimChoice &choice);

// Claims with the program that they are about, so that a recording can be checked where the
// database is not available.
struct ClaimFile
{
    DatabaseImage program;
    std::vector<Claim> claims;
};
constexpr uint64_t claim_schema = 1;
Value describe_claims(const ClaimFile &file);
// These throw std::invalid_argument with a message for people.
ClaimFile read_claim_file(const std::string &json);
Claim read_claim(Options &options);
} // namespace chernobog::trace
