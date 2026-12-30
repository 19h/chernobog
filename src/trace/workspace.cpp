#include "workspace.hpp"
#include "file.hpp"
#include <iterator>

namespace chernobog::trace
{
namespace fs = std::filesystem;

namespace
{
// Marks a database as a workspace: "RXTW".
constexpr uint64_t application = 0x52585457;

// Each step makes the next version of the tables and keeps what is in them. A
// step does not change any more after it was released.
constexpr const char *steps[] = {
    R"(
CREATE TABLE recording(
    key TEXT NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    notes TEXT NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE tag(
    recording TEXT NOT NULL REFERENCES recording ON DELETE CASCADE,
    position INTEGER NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY(recording, position)) STRICT, WITHOUT ROWID;
CREATE TABLE attachment(
    database TEXT NOT NULL,
    position INTEGER NOT NULL,
    path TEXT NOT NULL,
    key TEXT NOT NULL,
    active INTEGER NOT NULL,
    choice TEXT NOT NULL,
    scope TEXT NOT NULL,
    PRIMARY KEY(database, position)) STRICT, WITHOUT ROWID;
)",
    R"(
CREATE TABLE bookmark(
    recording TEXT NOT NULL,
    event INTEGER NOT NULL,
    name TEXT NOT NULL,
    note TEXT NOT NULL,
    color TEXT NOT NULL,
    collection TEXT NOT NULL,
    PRIMARY KEY(recording, event)) STRICT, WITHOUT ROWID;
)",
};

uint64_t read_pragma(Database &database, const char *pragma)
{
    Statement statement = database.query(pragma);
    statement.step();
    return statement.number(0);
}

// How many steps were made for the tables.
uint64_t version_of(Database &database)
{
    if (!database.query("SELECT 1 FROM sqlite_schema").step())
        return 0;
    if (read_pragma(database, "PRAGMA application_id") != application)
        throw StorageError("the file of the workspace belongs to something else");
    const uint64_t version = read_pragma(database, "PRAGMA user_version");
    if (version > std::size(steps))
        throw StorageError("a newer version has made the workspace");
    return version;
}

Workspace::Bookmarks read_bookmarks(Database &database, const std::string &key)
{
    Workspace::Bookmarks bookmarks;
    Statement rows = database.query(
        "SELECT event, name, note, color, collection FROM bookmark WHERE recording = ?", key);
    while (rows.step())
        bookmarks[rows.number(0)] = {rows.text(1), rows.text(2), rows.text(3), rows.text(4)};
    return bookmarks;
}
} // namespace

fs::path Workspace::default_file()
{
    const fs::path chosen = UserPlaces::variable("CHERNOBOG_TRACE_WORKSPACE");
    if (!chosen.empty())
        return chosen;
    const fs::path place = UserPlaces::data();
    if (place.empty())
        throw StorageError("the system does not tell a place for data of the user");
    return place / "chernobog" / "traces.sqlite";
}

std::optional<Database> Workspace::open(Database::Access access)
{
    std::error_code failure;
    const bool exists = fs::exists(file_, failure);
    if (access == Database::Access::read)
    {
        if (!exists)
            return std::nullopt;
        Database database(file_, access);
        if (version_of(database) == std::size(steps))
            return database;
    }
    else if (!exists && file_.has_parent_path())
    {
        fs::create_directories(file_.parent_path(), failure);
        if (failure)
            throw StorageError(file_.u8string() + " cannot be made: " + failure.message());
    }
    Database database(file_, Database::Access::write);
    if (version_of(database) == std::size(steps))
        return database;
    Transaction transaction(database, Database::Access::write);
    // Another process can have been faster.
    for (uint64_t step = version_of(database); step < std::size(steps); ++step)
        database.run(steps[step]);
    database.run(("PRAGMA application_id = " + std::to_string(application)).c_str());
    database.run(("PRAGMA user_version = " + std::to_string(std::size(steps))).c_str());
    transaction.commit();
    return database;
}

Workspace::Bookmarks Workspace::bookmarks(const std::string &key)
{
    std::optional<Database> database = open(Database::Access::read);
    return database ? read_bookmarks(*database, key) : Bookmarks();
}

void Workspace::change_bookmarks(const std::string &key,
                                 const std::function<void(Bookmarks &)> &change)
{
    std::optional<Database> database = open(Database::Access::write);
    Transaction transaction(*database, Database::Access::write);
    Bookmarks bookmarks = read_bookmarks(*database, key);
    change(bookmarks);
    database->change("DELETE FROM bookmark WHERE recording = ?", key);
    for (const auto &[event, bookmark] : bookmarks)
        database->change("INSERT INTO bookmark VALUES(?, ?, ?, ?, ?, ?)", key, event, bookmark.name,
                         bookmark.note, bookmark.color, bookmark.group);
    transaction.commit();
}

Workspace::Labels Workspace::labels(const std::string &key)
{
    Labels labels;
    std::optional<Database> database = open(Database::Access::read);
    if (!database)
        return labels;
    const Transaction view(*database, Database::Access::read);
    Statement recording = database->query("SELECT name, notes FROM recording WHERE key = ?", key);
    if (!recording.step())
        return labels;
    labels.name = recording.text(0);
    labels.notes = recording.text(1);
    Statement tags =
        database->query("SELECT name FROM tag WHERE recording = ? ORDER BY position", key);
    while (tags.step())
        labels.tags.push_back(tags.text(0));
    return labels;
}

void Workspace::set_labels(const std::string &key, const Labels &labels)
{
    std::optional<Database> database = open(Database::Access::write);
    Transaction transaction(*database, Database::Access::write);
    database->change("DELETE FROM recording WHERE key = ?", key);
    if (!labels.empty())
        database->change("INSERT INTO recording VALUES(?, ?, ?)", key, labels.name, labels.notes);
    uint64_t position = 0;
    for (const std::string &tag : labels.tags)
        database->change("INSERT INTO tag VALUES(?, ?, ?)", key, position++, tag);
    transaction.commit();
}

std::vector<Workspace::Attachment> Workspace::attachments(const std::string &name)
{
    std::vector<Attachment> attachments;
    std::optional<Database> database = open(Database::Access::read);
    if (!database)
        return attachments;
    Statement rows = database->query("SELECT path, key, active, choice, scope FROM attachment "
                                     "WHERE database = ? ORDER BY position",
                                     name);
    while (rows.step())
        attachments.push_back(
            {rows.text(0), rows.text(1), rows.number(2) != 0, rows.text(3), rows.text(4)});
    return attachments;
}

void Workspace::set_attachments(const std::string &name, const std::vector<Attachment> &attachments)
{
    std::optional<Database> database = open(Database::Access::write);
    Transaction transaction(*database, Database::Access::write);
    database->change("DELETE FROM attachment WHERE database = ?", name);
    uint64_t position = 0;
    for (const Attachment &attachment : attachments)
        database->change("INSERT INTO attachment VALUES(?, ?, ?, ?, ?, ?, ?)", name, position++,
                         attachment.path, attachment.key, uint64_t(attachment.is_active),
                         attachment.choice, attachment.scope);
    transaction.commit();
}

std::vector<Workspace::Recording> Workspace::recordings()
{
    std::vector<Recording> recordings;
    std::optional<Database> database = open(Database::Access::read);
    if (!database)
        return recordings;
    Statement rows = database->query("SELECT path, key, COUNT(DISTINCT database) FROM attachment "
                                     "GROUP BY path, key ORDER BY path, key");
    while (rows.step())
        recordings.push_back({rows.text(0), rows.text(1), rows.number(2)});
    return recordings;
}
} // namespace chernobog::trace
