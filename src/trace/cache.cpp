#include "cache.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <random>
#include <system_error>

namespace chernobog::trace
{
namespace fs = std::filesystem;

namespace
{
constexpr const char *database_name = "cache.sqlite";
// Marks a database as a cache: "RXTC".
constexpr uint64_t application = 0x52585443;
// Grows when the tables change. Older caches are made again.
constexpr uint64_t tables_version = 1;

// Parts of an entry with their versions. A version grows when the part would
// become different, for example after a correction of an importer. Only this
// part and those that are made from it are then made again.
constexpr const char *recording_part = "recording";
constexpr uint64_t recording_version = 1;
constexpr const char *summary_part = "summary";
constexpr uint64_t summary_version = 1;

constexpr const char *tables = R"(
CREATE TABLE recording(
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    format INTEGER NOT NULL,
    instructions INTEGER NOT NULL) STRICT;
CREATE TABLE part(
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL,
    -- In the directory of the recording. Null for a part that is in tables.
    file TEXT,
    bytes INTEGER NOT NULL,
    PRIMARY KEY(recording, kind)) STRICT, WITHOUT ROWID;
CREATE TABLE source(
    path TEXT NOT NULL PRIMARY KEY,
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE,
    bytes INTEGER NOT NULL,
    -- Null when the file could still change without a new time.
    modified INTEGER) STRICT, WITHOUT ROWID;
CREATE INDEX source_recording ON source(recording);
CREATE TABLE omission(
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE,
    position INTEGER NOT NULL,
    what TEXT NOT NULL,
    count INTEGER NOT NULL,
    first INTEGER NOT NULL,
    PRIMARY KEY(recording, position)) STRICT, WITHOUT ROWID;
CREATE TABLE summary(
    recording INTEGER PRIMARY KEY REFERENCES recording ON DELETE CASCADE,
    faulted INTEGER NOT NULL,
    partial INTEGER NOT NULL,
    emulated INTEGER NOT NULL,
    rewound INTEGER NOT NULL,
    gaps INTEGER NOT NULL) STRICT;
CREATE TABLE summary_context(
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE,
    lane INTEGER NOT NULL,
    context INTEGER NOT NULL,
    instructions INTEGER NOT NULL,
    first INTEGER NOT NULL,
    last INTEGER NOT NULL,
    PRIMARY KEY(recording, lane, context)) STRICT, WITHOUT ROWID;
CREATE TABLE summary_window(
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE,
    window INTEGER NOT NULL,
    lane INTEGER NOT NULL,
    instructions INTEGER NOT NULL,
    first INTEGER NOT NULL,
    last INTEGER NOT NULL,
    PRIMARY KEY(recording, window, lane)) STRICT, WITHOUT ROWID;
)";

// Tells without reading a file whether it was changed.
struct FileState
{
    uint64_t bytes = 0;
    fs::file_time_type modified;

    static FileState read(const fs::path &path)
    {
        return {uint64_t(fs::file_size(path)), fs::last_write_time(path)};
    }
    static std::optional<FileState> find(const fs::path &path)
    {
        try
        {
            return read(path);
        }
        catch (const std::system_error &)
        {
            return std::nullopt;
        }
    }
    uint64_t time() const { return uint64_t(modified.time_since_epoch().count()); }
    // Several changes in a row can have the same time.
    bool is_settled() const
    {
        return fs::file_time_type::clock::now() - modified >= std::chrono::seconds(2);
    }
    bool operator==(const FileState &other) const
    {
        return bytes == other.bytes && modified == other.modified;
    }
};

// The same text for every way to name a file, even a missing one.
std::string name_of_file(const fs::path &path)
{
    std::error_code failure;
    fs::path full = fs::weakly_canonical(fs::absolute(path), failure);
    if (failure)
        full = fs::absolute(path).lexically_normal();
    return full.u8string();
}

bool is_key(const std::string &text)
{
    return text.size() == 64 && text.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::string key_of(const Store &store)
{
    const Digest &identity = store.recording().directory().identity;
    return to_hex({identity.data(), identity.size()});
}

std::string key_of(Bytes trace, Progress *progress)
{
    constexpr size_t block = size_t(1) << 24;
    if (progress)
        progress->start(trace.size);
    Sha256 hash;
    for (size_t at = 0; at < trace.size; at += block)
    {
        const size_t size = std::min(block, trace.size - at);
        hash.update(trace.part(at, size));
        Progress::step(progress, size);
    }
    const Digest digest = hash.finish();
    return to_hex({digest.data(), digest.size()});
}

// Files of the cache have names such as "recording-0123456789abcdef.rxt", with
// ".partial" at the end while they are written.
std::string new_file_name()
{
    std::random_device device;
    uint8_t bytes[8];
    store_little64(bytes, uint64_t(device()) << 32 | device());
    return "recording-" + to_hex({bytes, sizeof bytes}) + ".rxt";
}

bool is_own_file(const fs::directory_entry &entry)
{
    std::error_code failure;
    if (entry.is_symlink(failure) || !entry.is_regular_file(failure))
        return false;
    const std::string name = entry.path().filename().u8string();
    const std::string begin = "recording-", end = ".rxt";
    const size_t digits = 16;
    const std::string rest =
        name.size() < begin.size() + digits ? "" : name.substr(begin.size() + digits);
    return !name.compare(0, begin.size(), begin) && (rest == end || rest == end + ".partial");
}

void remove_quietly(const fs::path &path)
{
    std::error_code ignored;
    fs::remove(path, ignored);
}

// Deletes files of the cache in the directory of an entry, and the directory
// when nothing else is in it. A file that is in use on Windows stays until
// `remove_stale`.
template <class Condition> void remove_files(const fs::path &directory, Condition &&is_unwanted)
{
    std::error_code failure;
    if (!fs::is_directory(fs::symlink_status(directory, failure)))
        return;
    std::vector<fs::path> files;
    for (fs::directory_iterator entry(directory, failure), end; !failure && entry != end;
         entry.increment(failure))
        if (is_own_file(*entry) && is_unwanted(*entry))
            files.push_back(entry->path());
    for (const fs::path &file : files)
        remove_quietly(file);
    remove_quietly(directory);
}

std::vector<fs::path> find_directories(const fs::path &root)
{
    std::vector<fs::path> directories;
    std::error_code failure;
    for (fs::directory_iterator entry(root, failure), end; !failure && entry != end;
         entry.increment(failure))
        if (is_key(entry->path().filename().u8string()))
            directories.push_back(entry->path());
    return directories;
}

bool always(const fs::directory_entry &) { return true; }

// A file that is deleted unless it becomes part of the cache.
class Unpublished
{
  public:
    explicit Unpublished(fs::path path) : path_(std::move(path)) {}
    ~Unpublished()
    {
        if (published_)
            return;
        remove_quietly(path_);
        remove_quietly(path_.parent_path());
    }
    Unpublished(const Unpublished &) = delete;
    Unpublished &operator=(const Unpublished &) = delete;

    std::string name() const { return path_.filename().u8string(); }
    void publish() { published_ = true; }

  private:
    fs::path path_;
    bool published_ = false;
};

// Whether the tables are those of this version. Otherwise they are older, or
// there are none.
bool is_current(Database &database)
{
    const auto read = [&](const char *pragma)
    {
        Statement statement = database.query(pragma);
        statement.step();
        return statement.number(0);
    };
    if (!database.query("SELECT 1 FROM sqlite_schema").step())
        return false;
    if (read("PRAGMA application_id") != application)
        throw CacheError(std::string("the directory has a ") + database_name +
                         " that belongs to something else");
    const uint64_t version = read("PRAGMA user_version");
    if (version > tables_version)
        throw CacheError("a newer version has made the cache");
    return version == tables_version;
}

// Whether a file that SQLite cannot read was a cache.
bool has_own_header(const fs::path &database)
{
    // See "The Database Header" in the description of the file format.
    std::array<char, 100> header{};
    std::ifstream file(database, std::ios::binary);
    file.read(header.data(), std::streamsize(header.size()));
    const Bytes bytes(header.data(), header.size());
    uint64_t owner = 0;
    for (size_t at = 68; at < 72; ++at)
        owner = owner << 8 | bytes[at];
    return bytes.part(0, 15).text() == "SQLite format 3" && owner == application;
}

fs::path read_variable(const char *name)
{
#ifdef _WIN32
    const wchar_t *value = _wgetenv(fs::u8path(name).c_str());
#else
    const char *value = std::getenv(name);
#endif
    return value ? fs::path(value) : fs::path();
}
} // namespace

const char *name_of(Cache::SourceState state)
{
    constexpr const char *names[] = {"present", "changed", "missing"};
    return names[size_t(state)];
}

fs::path Cache::default_root()
{
    const fs::path chosen = read_variable("CHERNOBOG_TRACE_CACHE");
    if (!chosen.empty())
        return chosen;
#if defined(_WIN32)
    fs::path place = read_variable("LOCALAPPDATA");
#elif defined(__APPLE__)
    fs::path place = read_variable("HOME");
    if (place.is_absolute())
        place = place / "Library" / "Caches";
#else
    // The XDG standard says that a relative path does not count.
    fs::path place = read_variable("XDG_CACHE_HOME");
    if (!place.is_absolute())
    {
        place = read_variable("HOME");
        if (place.is_absolute())
            place /= ".cache";
    }
#endif
    if (!place.is_absolute())
        throw CacheError("the system does not tell a place for caches");
    return place / "chernobog" / "trace";
}

Cache::Cache(fs::path root, Database::Access access)
    : root_(std::move(root)), database_(root_ / database_name, access)
{
}

std::unique_ptr<Cache> Cache::open(const fs::path &root)
{
    std::error_code failure;
    if (!fs::exists(root / database_name, failure))
        return nullptr;
    std::unique_ptr<Cache> cache(new Cache(root, Database::Access::read));
    if (!is_current(cache->database_))
        cache.reset();
    return cache;
}

std::unique_ptr<Cache> Cache::create(const fs::path &root)
{
    // Recordings can contain anything that was in the memory of the guest.
    if (fs::create_directories(root))
        fs::permissions(root, fs::perms::owner_all);
    std::unique_ptr<Cache> cache(new Cache(root, Database::Access::write));
    Database &database = cache->database_;
    if (is_current(database))
        return cache;
    std::vector<std::string> older;
    // Otherwise the order of the tables would matter.
    database.run("PRAGMA foreign_keys = OFF");
    {
        Transaction transaction(database, Database::Access::write);
        // Another process can have been faster.
        if (!is_current(database))
        {
            {
                Statement names =
                    database.query("SELECT name FROM sqlite_schema WHERE type = 'table'");
                while (names.step())
                    older.push_back(names.text(0));
            }
            for (const std::string &name : older)
                database.run(("DROP TABLE \"" + name + '"').c_str());
            database.run(tables);
            database.run(("PRAGMA application_id = " + std::to_string(application)).c_str());
            database.run(("PRAGMA user_version = " + std::to_string(tables_version)).c_str());
        }
        transaction.commit();
    }
    database.run("PRAGMA foreign_keys = ON");
    if (!older.empty())
        cache->remove_unlisted();
    return cache;
}

bool Cache::remove_all(const fs::path &root)
{
    const fs::path file = root / database_name;
    if (!fs::exists(file))
        return false;
    try
    {
        const std::unique_ptr<Cache> cache = create(root);
        cache->database_.run("DELETE FROM recording");
        // Gives the space back.
        cache->database_.run("VACUUM");
    }
    catch (const DamagedCacheError &)
    {
        if (!has_own_header(file))
            throw;
        fs::remove(file);
        remove_quietly(root / (std::string(database_name) + "-journal"));
    }
    for (const fs::path &directory : find_directories(root))
        remove_files(directory, always);
    return true;
}

std::optional<uint64_t> Cache::find(const std::string &key)
{
    Statement statement = database_.query("SELECT id FROM recording WHERE key = ?", key);
    return statement.step() ? std::optional<uint64_t>(statement.number(0)) : std::nullopt;
}

std::optional<std::string> Cache::find_source(const fs::path &path, bool is_same)
{
    Statement statement =
        database_.query("SELECT key, bytes, modified FROM source "
                        "JOIN recording ON recording.id = source.recording WHERE path = ?",
                        name_of_file(path));
    if (!statement.step())
        return std::nullopt;
    if (is_same)
    {
        const std::optional<FileState> state = FileState::find(path);
        const std::optional<uint64_t> modified = statement.optional_number(2);
        if (!state || !modified || state->bytes != statement.number(1) ||
            state->time() != *modified)
            return std::nullopt;
    }
    return statement.text(0);
}

std::optional<OpenTrace> Cache::read_converted(const std::string &key)
{
    // Others can change the cache, but not between the queries.
    Transaction view(database_, Database::Access::read);
    Statement part =
        database_.query("SELECT recording, file, bytes, format, instructions FROM part "
                        "JOIN recording ON recording.id = part.recording "
                        "WHERE key = ? AND kind = ? AND version = ?",
                        key, std::string(recording_part), recording_version);
    if (!part.step() || part.number(3) > uint64_t(SourceFormat::memory_trace))
        return std::nullopt;
    OpenTrace trace;
    try
    {
        const std::shared_ptr<const MappedFile> file =
            MappedFile::open(root_ / key / fs::u8path(part.text(1)).filename());
        if (file->bytes().size != part.number(2))
            return std::nullopt;
        trace.store = std::make_shared<const Store>(file, file->bytes());
    }
    catch (const std::system_error &)
    {
        return std::nullopt;
    }
    catch (const FormatError &)
    {
        return std::nullopt;
    }
    trace.report.format = SourceFormat(part.number(3));
    trace.report.instructions = part.number(4);
    Statement omission = database_.query(
        "SELECT what, count, first FROM omission WHERE recording = ? ORDER BY position",
        part.number(0));
    while (omission.step())
        trace.report.omissions.push_back(
            {omission.text(0), omission.number(1), omission.number(2)});
    trace.summary = load_summary(part.number(0));
    return trace;
}

std::optional<Summary> Cache::read_summary(const std::string &key)
{
    Transaction view(database_, Database::Access::read);
    const std::optional<uint64_t> recording = find(key);
    return recording ? load_summary(*recording) : std::nullopt;
}

std::optional<Summary> Cache::load_summary(uint64_t recording)
{
    Statement facts = database_.query(
        "SELECT faulted, partial, emulated, rewound, gaps FROM summary "
        "JOIN part USING(recording) WHERE recording = ? AND kind = ? AND version = ?",
        recording, std::string(summary_part), summary_version);
    if (!facts.step())
        return std::nullopt;
    Summary summary;
    for (size_t outcome = 1; outcome < summary.outcomes.size(); ++outcome)
        summary.outcomes[outcome] = facts.number(int(outcome) - 1);
    summary.gaps = facts.number(4);
    Statement contexts =
        database_.query("SELECT lane, context, instructions, first, last FROM summary_context "
                        "WHERE recording = ? ORDER BY lane, context",
                        recording);
    while (contexts.step())
        summary.contexts.push_back({uint32_t(contexts.number(0)), contexts.number(1),
                                    contexts.number(2), contexts.number(3), contexts.number(4)});
    Statement windows =
        database_.query("SELECT window, lane, instructions, first, last FROM summary_window "
                        "WHERE recording = ? ORDER BY window, lane",
                        recording);
    while (windows.step())
        summary.windows.push_back({windows.number(0), uint32_t(windows.number(1)),
                                   windows.number(2), windows.number(3), windows.number(4)});
    return summary;
}

void Cache::store_converted(uint64_t recording, const std::string &file, const OpenTrace &trace)
{
    database_.change("INSERT OR REPLACE INTO part VALUES(?, ?, ?, ?, ?)", recording,
                     std::string(recording_part), recording_version, file,
                     uint64_t(trace.store->recording().file().size));
    database_.change("DELETE FROM omission WHERE recording = ?", recording);
    uint64_t position = 0;
    for (const Omission &omission : trace.report.omissions)
        database_.change("INSERT INTO omission VALUES(?, ?, ?, ?, ?)", recording, position++,
                         omission.what, omission.count, omission.first);
}

void Cache::store_summary(uint64_t recording, const Summary &summary)
{
    database_.change("INSERT OR REPLACE INTO part VALUES(?, ?, ?, ?, ?)", recording,
                     std::string(summary_part), summary_version, nullptr, uint64_t(0));
    database_.change("DELETE FROM summary_context WHERE recording = ?", recording);
    database_.change("DELETE FROM summary_window WHERE recording = ?", recording);
    database_.change("INSERT OR REPLACE INTO summary VALUES(?, ?, ?, ?, ?, ?)", recording,
                     summary.outcomes[1], summary.outcomes[2], summary.outcomes[3],
                     summary.outcomes[4], summary.gaps);
    for (const ContextSummary &context : summary.contexts)
        database_.change("INSERT INTO summary_context VALUES(?, ?, ?, ?, ?, ?)", recording,
                         context.lane, context.context, context.instructions, context.first,
                         context.last);
    for (const WindowSummary &window : summary.windows)
        database_.change("INSERT INTO summary_window VALUES(?, ?, ?, ?, ?, ?)", recording,
                         window.window, window.lane, window.instructions, window.first,
                         window.last);
}

OpenTrace Cache::open_trace(const fs::path &path, Progress *progress)
{
    std::shared_ptr<const MappedFile> file;
    try
    {
        file = MappedFile::open(path);
    }
    catch (const std::system_error &)
    {
        const std::optional<std::string> key = find_source(path, false);
        std::optional<OpenTrace> trace;
        if (key)
            trace = read_converted(*key);
        if (!trace)
            throw;
        trace->warning = "the file cannot be read; this is its converted copy from the cache";
        return std::move(*trace);
    }
    if (require_format(file->bytes()) == SourceFormat::rxt)
    {
        OpenTrace trace = chernobog::trace::open_trace(file, progress);
        trace.summary = read_summary(key_of(*trace.store));
        return trace;
    }
    std::optional<std::string> key = find_source(path, true);
    if (!key)
        key = key_of(file->bytes(), progress);
    if (std::optional<OpenTrace> trace = read_converted(*key))
        return std::move(*trace);
    OpenTrace trace = chernobog::trace::open_trace(file, progress);
    if (find_source(path, false))
        trace.warning = "the cache has no usable copy of the file as it is now";
    return trace;
}

Cache::Added Cache::add(const fs::path &path, Progress *progress)
{
    // `added` lets go of the file before it is deleted, which Windows demands.
    std::optional<Unpublished> converted;
    Added added;
    OpenTrace &trace = added.trace;
    const FileState state = FileState::read(path);
    const std::shared_ptr<const MappedFile> file = MappedFile::open(path);
    const SourceFormat format = require_format(file->bytes());
    if (format == SourceFormat::rxt)
    {
        trace = chernobog::trace::open_trace(file, progress);
        added.key = key_of(*trace.store);
        trace.summary = read_summary(added.key);
    }
    else
    {
        const std::optional<std::string> known = find_source(path, true);
        added.key = known ? *known : key_of(file->bytes(), progress);
        if (std::optional<OpenTrace> cached = read_converted(added.key))
            trace = std::move(*cached);
        else
        {
            const fs::path directory = root_ / added.key;
            const fs::path name = directory / new_file_name();
            fs::create_directories(directory);
            converted.emplace(name);
            NewFile target(name);
            trace.report = import_trace(
                file->bytes(), format, {}, [&](Bytes bytes) { target.write(bytes); }, progress);
            target.commit();
            const std::shared_ptr<const MappedFile> copy = MappedFile::open(name);
            trace.store = std::make_shared<const Store>(copy, copy->bytes());
            trace.store->verify(progress);
            added.built.push_back(recording_part);
        }
    }
    const bool has_summary = trace.summary.has_value();
    if (!has_summary)
    {
        trace.summary = summarize(*trace.store, progress);
        added.built.push_back(summary_part);
    }
    if (!(FileState::read(path) == state))
        throw CacheError("the file was changed while it was read");
    Progress::check(progress);

    // Everything is ready, and becomes visible at once.
    std::string replaced;
    {
        Transaction transaction(database_, Database::Access::write);
        database_.change("INSERT INTO recording(key, format, instructions) VALUES(?, ?, ?) "
                         "ON CONFLICT(key) DO UPDATE SET instructions = excluded.instructions",
                         added.key, uint64_t(format), trace.store->events());
        const uint64_t recording = find(added.key).value();
        if (converted)
        {
            Statement old =
                database_.query("SELECT file FROM part WHERE recording = ? AND kind = ?", recording,
                                std::string(recording_part));
            if (old.step())
                replaced = old.text(0);
        }
        if (converted)
            store_converted(recording, converted->name(), trace);
        if (!has_summary)
            store_summary(recording, *trace.summary);
        database_.change("INSERT OR REPLACE INTO source VALUES(?, ?, ?, ?)", name_of_file(path),
                         recording, state.bytes,
                         state.is_settled() ? std::optional<uint64_t>(state.time()) : std::nullopt);
        transaction.commit();
    }
    if (converted)
        converted->publish();
    if (!replaced.empty())
        remove_quietly(root_ / added.key / fs::u8path(replaced).filename());
    return added;
}

std::vector<Cache::Entry> Cache::entries()
{
    Transaction view(database_, Database::Access::read);
    std::vector<Entry> entries;
    Statement rows = database_.query(
        "SELECT id, key, format, instructions, "
        "(SELECT coalesce(sum(bytes), 0) FROM part WHERE part.recording = recording.id) "
        "FROM recording ORDER BY key");
    while (rows.step())
    {
        Entry entry;
        entry.key = rows.text(1);
        entry.format = SourceFormat(std::min(rows.number(2), uint64_t(SourceFormat::memory_trace)));
        entry.instructions = rows.number(3);
        entry.bytes = rows.number(4);
        Statement sources = database_.query(
            "SELECT path, bytes, modified FROM source WHERE recording = ? ORDER BY path",
            rows.number(0));
        while (sources.step())
        {
            Source source;
            source.path = sources.text(0);
            const std::optional<FileState> state = FileState::find(fs::u8path(source.path));
            const std::optional<uint64_t> modified = sources.optional_number(2);
            if (!state)
                source.state = SourceState::missing;
            else if (state->bytes != sources.number(1) || (modified && *modified != state->time()))
                source.state = SourceState::changed;
            entry.sources.push_back(std::move(source));
        }
        entries.push_back(std::move(entry));
    }
    return entries;
}

bool Cache::remove(const std::string &key)
{
    if (!is_key(key))
        return false;
    {
        Transaction transaction(database_, Database::Access::write);
        if (!find(key))
            return false;
        database_.change("DELETE FROM recording WHERE key = ?", key);
        transaction.commit();
    }
    remove_files(root_ / key, always);
    return true;
}

size_t Cache::remove_stale()
{
    size_t removed = 0;
    for (const Entry &entry : entries())
        if (std::none_of(entry.sources.begin(), entry.sources.end(),
                         [](const Source &source) { return source.state == SourceState::present; }))
            removed += remove(entry.key);
    remove_unlisted();
    return removed;
}

// Deletes files that no entry has. A build that still runs has not listed its
// files yet, so that new ones stay.
void Cache::remove_unlisted()
{
    for (const fs::path &directory : find_directories(root_))
    {
        std::vector<std::string> listed;
        Statement files =
            database_.query("SELECT file FROM part JOIN recording ON recording.id = recording "
                            "WHERE key = ? AND file IS NOT NULL",
                            directory.filename().u8string());
        while (files.step())
            listed.push_back(files.text(0));
        remove_files(directory,
                     [&](const fs::directory_entry &entry)
                     {
                         std::error_code failure;
                         const fs::file_time_type modified = entry.last_write_time(failure);
                         const std::string name = entry.path().filename().u8string();
                         return !failure && !std::count(listed.begin(), listed.end(), name) &&
                                fs::file_time_type::clock::now() - modified >=
                                    std::chrono::hours(24);
                     });
    }
}
} // namespace chernobog::trace
