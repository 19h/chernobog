#pragma once
#include "database.hpp"
#include "import.hpp"

namespace chernobog::trace
{
// Identifies the contents of a file, wherever it is: the identity of a
// recording, or SHA-256 of an older trace.
std::string key_of(const Store &recording);
std::string key_of(const MappedFile &older_trace, Progress *progress = nullptr);

// What was derived from recordings, so that it has to be made only once:
// converted older traces and summaries. Everything in it can be made again, and
// recordings themselves are only read, wherever they are.
//
// A database lists what there is. A build writes new files first and enters all
// of them in one transaction when they are complete and checked. A build that
// fails or is cancelled therefore leaves the cache as it was. Several processes
// can use the same cache. An object belongs to one thread at a time.
class Cache
{
  public:
    // The environment variable CHERNOBOG_TRACE_CACHE, or the place where the
    // system keeps caches of this user. Throws StorageError when there is none.
    static std::filesystem::path default_root();

    // Reads a cache. Null when it does not exist or an older version made it.
    // Throws StorageError when it cannot be used.
    static std::unique_ptr<Cache> open(const std::filesystem::path &root);
    // Reads and extends a cache. Makes it when it does not exist, and empties
    // one that an older version made.
    static std::unique_ptr<Cache> create(const std::filesystem::path &root);
    // Empties a cache, even a damaged one. Files that are not part of it stay.
    // Returns false when there is none.
    static bool remove_all(const std::filesystem::path &root);

    // Like the function of the same name, but uses what is in the cache. It
    // does not change the cache. A trace that was converted can be opened when
    // its file is missing.
    OpenTrace open_trace(const std::filesystem::path &path, Progress *progress = nullptr);

    struct Added
    {
        OpenTrace trace;
        // As `key_of` makes it.
        std::string key;
        // The parts that were made now. The others were there.
        std::vector<std::string> built;
    };
    // Makes everything for a file that is not in the cache yet.
    Added add(const std::filesystem::path &path, Progress *progress = nullptr);

    // The key of the file that was added from there, whatever is there now.
    std::optional<std::string> last_key(const std::filesystem::path &path);
    // A file with these contents that was added and not changed since.
    std::optional<std::filesystem::path> find_file(const std::string &key);

    enum class SourceState : uint8_t
    {
        present,
        // Its size or time is not that of the file that was added.
        changed,
        missing
    };
    struct Source
    {
        std::string path;
        SourceState state = SourceState::present;
    };
    struct Entry
    {
        std::string key;
        SourceFormat format = SourceFormat::rxt;
        uint64_t instructions = 0;
        // Size of the files in the cache.
        uint64_t bytes = 0;
        // Where files with these contents were.
        std::vector<Source> sources;
    };
    // In ascending order of their keys.
    std::vector<Entry> entries();
    // Returns false when there is no such entry.
    bool remove(const std::string &key);
    // Removes the entries without a present source, and the files that
    // interrupted builds have left. Returns the number of entries.
    size_t remove_stale();

  private:
    Cache(std::filesystem::path root, Database::Access access);

    // The number of an entry in the tables.
    std::optional<uint64_t> find(const std::string &key);
    // The key of the file that was at `path`. With `is_same`, only if the file
    // has not changed since.
    std::optional<std::string> find_source(const std::filesystem::path &path, bool is_same);
    // Nothing when the copy is missing or damaged. It is then made again.
    std::optional<OpenTrace> read_converted(const std::string &key);
    std::optional<Summary> read_summary(const std::string &key);
    std::optional<Summary> load_summary(uint64_t recording);
    void store_converted(uint64_t recording, const std::string &file, const OpenTrace &trace);
    void store_summary(uint64_t recording, const Summary &summary);
    void remove_unlisted();

    std::filesystem::path root_;
    Database database_;
};
const char *name_of(Cache::SourceState state);
} // namespace chernobog::trace
