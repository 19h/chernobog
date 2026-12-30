#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

struct sqlite3;
struct sqlite3_stmt;

namespace chernobog::trace
{
// The cache or the workspace cannot be used. Recordings can be read without
// them.
struct StorageError : std::runtime_error
{
    using std::runtime_error::runtime_error;
};
// The file of the database is damaged. It has to be deleted.
struct DamagedStorageError : StorageError
{
    using StorageError::StorageError;
};

// A prepared statement of SQL. Numbers keep their 64 bits, but SQL compares them
// as signed ones. Every function throws StorageError.
class Statement
{
  public:
    Statement(sqlite3 *database, const char *sql);

    // Sets the next parameter.
    void bind(uint64_t value);
    void bind(const std::string &value);
    void bind(const std::optional<uint64_t> &value);
    void bind(std::nullptr_t);

    // Goes to the next row of the result. Returns false at the end.
    bool step();
    // Columns of the row, counted from zero.
    uint64_t number(int column) const;
    std::optional<uint64_t> optional_number(int column) const;
    std::string text(int column) const;

  private:
    void check(int status) const;

    struct Finalize
    {
        void operator()(sqlite3_stmt *statement) const;
    };
    std::unique_ptr<sqlite3_stmt, Finalize> statement_;
    int bound_ = 0;
};

// An SQLite database. An object belongs to one thread at a time; several
// processes can use the same file.
class Database
{
  public:
    enum class Access
    {
        read,
        // Makes the file when it does not exist.
        write
    };
    Database(const std::filesystem::path &path, Access access);

    // Runs statements that have no parameters.
    void run(const char *sql);
    template <class... Values> Statement query(const char *sql, const Values &...values)
    {
        Statement statement(handle_.get(), sql);
        (statement.bind(values), ...);
        return statement;
    }
    template <class... Values> void change(const char *sql, const Values &...values)
    {
        query(sql, values...).step();
    }

  private:
    struct Close
    {
        void operator()(sqlite3 *database) const;
    };
    std::unique_ptr<sqlite3, Close> handle_;
};

// Changes that become visible together, or a view that others do not change
// while it is read. It is undone unless it was committed.
class Transaction
{
  public:
    Transaction(Database &database, Database::Access access);
    ~Transaction();
    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;

    void commit();

  private:
    Database &database_;
    bool committed_ = false;
};
} // namespace chernobog::trace
