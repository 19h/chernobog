#include "database.hpp"
#include <sqlite3.h>

namespace chernobog::trace
{
namespace
{
// Another process holds the database only while it publishes something.
constexpr int patience_in_milliseconds = 10000;

[[noreturn]] void fail(const std::string &file, sqlite3 *database, int status)
{
    const std::string reason = database ? sqlite3_errmsg(database) : sqlite3_errstr(status);
    const int kind = status & 0xff;
    if (kind == SQLITE_CORRUPT || kind == SQLITE_NOTADB)
        throw DamagedStorageError(file + " is damaged: " + reason);
    throw StorageError(file + " cannot be used: " + reason);
}

// For a database that is open.
[[noreturn]] void fail(sqlite3 *database, int status)
{
    const char *file = sqlite3_db_filename(database, "main");
    fail(file ? file : "the database", database, status);
}

// The library otherwise does this when it needs it, partly without a lock.
bool prepare_library()
{
    const int status = sqlite3_initialize();
    if (status != SQLITE_OK)
        fail("SQLite", nullptr, status);
    uint8_t random = 0;
    sqlite3_randomness(sizeof random, &random);
    return true;
}
} // namespace

void Statement::Finalize::operator()(sqlite3_stmt *statement) const { sqlite3_finalize(statement); }

Statement::Statement(sqlite3 *database, const char *sql)
{
    sqlite3_stmt *statement = nullptr;
    const int status = sqlite3_prepare_v2(database, sql, -1, &statement, nullptr);
    if (status != SQLITE_OK)
        fail(database, status);
    statement_.reset(statement);
}

void Statement::check(int status) const
{
    if (status != SQLITE_OK)
        fail(sqlite3_db_handle(statement_.get()), status);
}

void Statement::bind(uint64_t value)
{
    check(sqlite3_bind_int64(statement_.get(), ++bound_, sqlite3_int64(value)));
}

void Statement::bind(const std::string &value)
{
    check(sqlite3_bind_text64(statement_.get(), ++bound_, value.data(), value.size(),
                              SQLITE_TRANSIENT, SQLITE_UTF8));
}

void Statement::bind(const std::optional<uint64_t> &value)
{
    if (value)
        bind(*value);
    else
        bind(nullptr);
}

void Statement::bind(std::nullptr_t) { check(sqlite3_bind_null(statement_.get(), ++bound_)); }

bool Statement::step()
{
    const int status = sqlite3_step(statement_.get());
    if (status != SQLITE_ROW && status != SQLITE_DONE)
        check(status);
    return status == SQLITE_ROW;
}

uint64_t Statement::number(int column) const
{
    return uint64_t(sqlite3_column_int64(statement_.get(), column));
}

std::optional<uint64_t> Statement::optional_number(int column) const
{
    if (sqlite3_column_type(statement_.get(), column) == SQLITE_NULL)
        return std::nullopt;
    return number(column);
}

std::string Statement::text(int column) const
{
    const unsigned char *text = sqlite3_column_text(statement_.get(), column);
    const int size = sqlite3_column_bytes(statement_.get(), column);
    return text ? std::string(reinterpret_cast<const char *>(text), size_t(size)) : std::string();
}

void Database::Close::operator()(sqlite3 *database) const { sqlite3_close_v2(database); }

Database::Database(const std::filesystem::path &path, Access access)
{
    // Several threads can open the first database of the process at the same time.
    [[maybe_unused]] static const bool is_ready = prepare_library();
    const int flags =
        access == Access::read ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
    sqlite3 *database = nullptr;
    const int status = sqlite3_open_v2(path.u8string().c_str(), &database, flags, nullptr);
    // There is an object even after most failures.
    handle_.reset(database);
    if (status != SQLITE_OK)
        fail(path.u8string(), database, status);
    sqlite3_busy_timeout(database, patience_in_milliseconds);
    run("PRAGMA foreign_keys = ON");
}

void Database::run(const char *sql)
{
    const int status = sqlite3_exec(handle_.get(), sql, nullptr, nullptr, nullptr);
    if (status != SQLITE_OK)
        fail(handle_.get(), status);
}

Transaction::Transaction(Database &database, Database::Access access) : database_(database)
{
    // A writer waits here for others, and not in the middle.
    database_.run(access == Database::Access::write ? "BEGIN IMMEDIATE" : "BEGIN");
}

Transaction::~Transaction()
{
    if (committed_)
        return;
    try
    {
        database_.run("ROLLBACK");
    }
    catch (const StorageError &)
    {
        // Some failures have already undone it.
    }
}

void Transaction::commit()
{
    database_.run("COMMIT");
    committed_ = true;
}
} // namespace chernobog::trace
