#pragma once
#include "function_text.hpp"
#include "mapping.hpp"
#include <map>

namespace chernobog::trace
{
// What a database has from an address on, with an item of each for every byte.
struct DatabaseCode
{
    std::vector<uint8_t> bytes;
    // Whether the database has the byte.
    std::vector<bool> is_known;
    // Whether the loader changes it, as for `compare_code`.
    std::vector<bool> is_fixed;

    bool operator==(const DatabaseCode &other) const
    {
        return bytes == other.bytes && is_known == other.is_known && is_fixed == other.is_fixed;
    }
};
// Compares an instruction with the code from its address on.
CodeMatch compare_code(const rxt::Form &form, const DatabaseCode &code);

// A function of a database.
struct DatabaseFunction
{
    // Where it starts.
    uint64_t address = 0;
    // They do not overlap, and need not be next to each other.
    std::vector<AddressRange> areas;
};

// A value that a function is given, or that it gives back.
struct Parameter
{
    std::string name, type;
    NumberLook look;
    // In bytes.
    uint32_t size = 0;
    // The register that has it, as `find_register` reads it.
    std::string place;
    // Where it is on the stack instead: bytes above the stack pointer from before
    // the call. Both are missing when it is in several places.
    std::optional<uint64_t> stack;
};
// What a database tells about the values of a function.
struct Prototype
{
    std::vector<Parameter> arguments;
    // Missing when it gives nothing back.
    std::optional<Parameter> result;
    // Whether there can be more arguments.
    bool is_variadic = false;
};

// See claims.hpp.
struct ClaimCollection;
class Priorities;

// The database that a session belongs to. Only the thread that asks calls it.
class DatabaseReader
{
  public:
    virtual ~DatabaseReader() = default;
    virtual DatabaseCode read(uint64_t address, size_t size) = 0;
    // In the order of their addresses.
    virtual std::vector<DatabaseFunction> functions() = 0;
    // What people call the code or data that starts at an address, or empty.
    virtual std::string name(uint64_t address);
    // The address that has exactly this name, without changes for people.
    virtual std::optional<uint64_t> find(const std::string &name);
    // For the function that starts at an address. Nothing when its type is not known.
    virtual std::optional<Prototype> prototype(uint64_t address);
    // What the decompiler shows for the function that has an address. Throws
    // UnavailableError with the reason when there is nothing.
    virtual FunctionText read_text(uint64_t address);
    // What analyses of the database conclude about its code, without recordings: about the
    // functions that have these addresses, or about all of them. Analyses that need the
    // decompiler can be run before that for functions that they have not seen yet. Throws
    // UnavailableError when there is no decompiler for that.
    virtual ClaimCollection claims(const std::vector<uint64_t> &functions, bool decompiles);
    // How recordings change the order in which analyses look at the code. Null when there is no
    // such analysis.
    virtual Priorities *priorities() { return nullptr; }
};

// Compares code with the database, which is read in larger pieces and must not
// change meanwhile.
class CodeComparer
{
  public:
    explicit CodeComparer(DatabaseReader &database) : database_(database) {}

    CodeMatch compare(uint64_t address, const rxt::Form &form);
    // Those of the database for the last comparison, up to the first one that it
    // does not have.
    const std::vector<uint8_t> &bytes() const { return bytes_; }

  private:
    static constexpr uint64_t block_size = 0x4000;

    const DatabaseCode &block(uint64_t number);
    void read(uint64_t address, size_t size);

    DatabaseReader &database_;
    // By their address, in units of their size.
    std::map<uint64_t, DatabaseCode> blocks_;
    std::vector<uint8_t> bytes_;
    std::vector<bool> is_fixed_;
};

// How much of the code at an address is what the database shows.
struct AddressMatch
{
    CodeMatch best = CodeMatch::unknown;
    // Executions of code that is the same or was only relocated.
    uint64_t matching = 0;

    void add(CodeMatch match, uint64_t executions);
};
} // namespace chernobog::trace
