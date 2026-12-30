#pragma once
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
};

// The database that a session belongs to.
class DatabaseReader
{
  public:
    virtual ~DatabaseReader() = default;
    // Is called in the thread that asks.
    virtual DatabaseCode read(uint64_t address, size_t size) = 0;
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
