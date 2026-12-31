#include "trace/cache.hpp"
#include "trace/report.hpp"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <set>
#include <system_error>
#include <thread>

using namespace chernobog::trace;
namespace fs = std::filesystem;

namespace
{
int failures = 0;

void check(bool condition, const std::string &description)
{
    if (condition)
        return;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
}

void write_file(const fs::path &path, const std::string &text)
{
    std::ofstream(path, std::ios::binary | std::ios::trunc) << text;
}

std::string read_file(const fs::path &path)
{
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

// The cache trusts the time of a file only when it is not new.
void make_old(const fs::path &path)
{
    fs::last_write_time(path, fs::file_time_type::clock::now() - std::chrono::hours(48));
}

// A trace of threads that run a loop.
std::string make_trace(size_t lines, unsigned step = 4)
{
    std::string text;
    for (size_t line = 0; line < lines; ++line)
    {
        char row[96];
        std::snprintf(row, sizeof row, "[tid=%u] INS 0x%016llx  x86_64   90\n",
                      unsigned(line / 100 % 3) + 1, 0x401000ull + line % 97 * step);
        text += row;
    }
    return text + "a damaged line\n";
}

// Relative names of all files in a directory.
std::set<std::string> files_in(const fs::path &directory)
{
    std::set<std::string> files;
    for (const fs::directory_entry &entry : fs::recursive_directory_iterator(directory))
        if (!entry.is_directory())
            files.insert(fs::relative(entry.path(), directory).generic_u8string());
    return files;
}

// Everything that a user sees of a trace, as far as it does not depend on where
// it was read from.
std::string describe(const OpenTrace &trace)
{
    const Store &store = *trace.store;
    const Summary summary = trace.summary ? *trace.summary : summarize(store);
    return describe_recording(trace).json() + describe_statistics(store, summary).json() +
           describe_contexts(store, summary).value().json() +
           describe_windows(summary).value().json() +
           describe_events(store, Filter(), 0, 200).value().json();
}

template <class Error, class Action> bool throws(Action &&action)
{
    try
    {
        action();
    }
    catch (const Error &)
    {
        return true;
    }
    return false;
}

// A new directory with a trace and a place for a cache.
struct Place
{
    fs::path directory, trace, root;

    Place(const fs::path &work, const std::string &name)
        : directory(work / name), trace(directory / "trace.txt"), root(directory / "cache")
    {
        fs::create_directories(directory);
        write_file(trace, make_trace(5000));
        make_old(trace);
    }
};

void test_lifecycle(const fs::path &work)
{
    const Place place(work, "lifecycle");
    const std::string contents = read_file(place.trace);
    check(!Cache::open(place.root) && !fs::exists(place.root), "looking for a cache makes one");
    check(!Cache::remove_all(place.root), "there is no cache to remove");
    const std::string expected = describe(open_trace(place.trace));

    const std::unique_ptr<Cache> cache = Cache::create(place.root);
    check(describe(cache->open_trace(place.trace)) == expected && cache->entries().empty(),
          "opening a trace changes the cache");
    Cache::Added added = cache->add(place.trace);
    check(added.built == std::vector<std::string>{"recording", "summary"} && added.trace.summary,
          "the parts of a new entry");
    check(describe(added.trace) == expected, "a new entry differs from the trace");
    check(cache->add(place.trace).built.empty(), "an entry is made twice");

    const std::unique_ptr<Cache> reader = Cache::open(place.root);
    OpenTrace cached = reader->open_trace(place.trace);
    check(cached.summary && cached.warning.empty() && describe(cached) == expected,
          "a trace from the cache differs");
    const std::vector<Cache::Entry> entries = reader->entries();
    check(entries.size() == 1 && entries[0].key == added.key &&
              entries[0].format == SourceFormat::user_text && entries[0].instructions == 5000 &&
              entries[0].bytes == cached.store->recording().file().size &&
              entries[0].sources.size() == 1 &&
              entries[0].sources[0].state == Cache::SourceState::present,
          "the list of entries");

    // At another place, and under another name of the same place
    const fs::path moved = place.directory / "moved.txt";
    fs::rename(place.trace, moved);
    check(reader->open_trace(moved).summary.has_value(), "a moved trace is not found");
    check(reader->entries()[0].sources[0].state == Cache::SourceState::missing,
          "the state of a missing file");
    OpenTrace missing = reader->open_trace(place.directory / "." / "trace.txt");
    check(!missing.warning.empty() && describe(missing) == expected, "a missing trace");
    check(throws<std::system_error>([&] { reader->open_trace(place.directory / "none"); }),
          "a file that never existed");
    check(cache->add(moved).built.empty() && cache->entries()[0].sources.size() == 2,
          "a moved trace is converted again");

    // Other contents
    write_file(place.trace, make_trace(5000, 8));
    const OpenTrace changed = reader->open_trace(place.trace);
    check(!changed.warning.empty() && !changed.summary &&
              describe(changed) == describe(open_trace(place.trace)),
          "a changed trace");
    check(reader->entries()[0].sources[1].state == Cache::SourceState::changed,
          "the state of a changed file");
    // The file is so new that its time says nothing.
    check(cache->add(place.trace).built.size() == 2 && cache->entries().size() == 2,
          "the changed trace has no entry of its own");
    write_file(place.trace, contents);
    check(describe(reader->open_trace(place.trace)) == expected, "a trace that was changed back");

    // Files of others stay, whatever is removed. On Windows, those of open
    // traces stay as well.
    added.trace = cached = missing = OpenTrace();
    const fs::path foreign = place.root / added.key / "notes.txt";
    write_file(foreign, "mine");
    write_file(place.root / "notes.txt", "mine");
    fs::remove(moved);
    check(cache->remove_stale() == 1 && cache->entries().size() == 1, "removal of stale entries");
    check(files_in(place.root / added.key) == std::set<std::string>{"notes.txt"},
          "removal of an entry");
    check(!cache->remove(added.key) && !cache->remove("../lifecycle"), "removal of something else");
    check(cache->remove(cache->entries()[0].key) && cache->entries().empty(), "removal by key");
    cache->add(place.trace);
    check(Cache::remove_all(place.root) && reader->entries().empty(), "removal of everything");
    check(files_in(place.root) ==
              std::set<std::string>{"cache.sqlite", "notes.txt", added.key + "/notes.txt"},
          "files after the removal of everything");
    check(read_file(place.trace) == contents, "the trace was changed");
}

void test_recording(const fs::path &work, const fs::path &fixtures)
{
    const fs::path directory = work / "recording";
    fs::create_directories(directory);
    const fs::path file = directory / "run.rxt";
    fs::copy_file(fixtures / "x86_64.rxt", file);
    const std::unique_ptr<Cache> cache = Cache::create(directory / "cache");
    const std::string expected = describe(open_trace(file));
    check(cache->add(file).built == std::vector<std::string>{"summary"},
          "the parts of a recording");
    check(files_in(directory / "cache") == std::set<std::string>{"cache.sqlite"},
          "a recording is copied");
    {
        const OpenTrace cached = cache->open_trace(file);
        check(cached.summary && describe(cached) == expected, "a recording with its summary");
    }
    fs::remove(file);
    check(throws<std::system_error>([&] { cache->open_trace(file); }), "a missing recording");
}

void test_versions(const fs::path &work)
{
    const Place place(work, "versions");
    const fs::path file = place.root / "cache.sqlite";
    const std::string expected = describe(open_trace(place.trace));
    std::unique_ptr<Cache> cache = Cache::create(place.root);
    cache->add(place.trace);
    const std::set<std::string> files = files_in(place.root);
    Database database(file, Database::Access::write);

    database.run("UPDATE part SET version = 0 WHERE kind = 'summary'");
    check(!cache->open_trace(place.trace).summary, "a summary of another version");
    check(cache->add(place.trace).built == std::vector<std::string>{"summary"} &&
              files_in(place.root) == files,
          "only one part was old");
    database.run("UPDATE part SET version = 0 WHERE kind = 'recording'");
    check(!cache->open_trace(place.trace).warning.empty(), "a recording of another version");
    check(cache->add(place.trace).built.size() == 2 && files_in(place.root).size() == 2 &&
              files_in(place.root) != files,
          "an old recording is replaced");
    check(describe(cache->open_trace(place.trace)) == expected, "after new parts were made");

    // Tables of an older version
    cache.reset();
    database.run("PRAGMA user_version = 0; CREATE TABLE something(id INTEGER)");
    check(!Cache::open(place.root), "an old cache is read");
    cache = Cache::create(place.root);
    check(cache->entries().empty() && Cache::open(place.root) &&
              throws<StorageError>([&] { database.run("SELECT * FROM something"); }),
          "an old cache is replaced");
    cache->add(place.trace);

    // Nobody but a newer version may touch its cache.
    database.run("PRAGMA user_version = 1000");
    const std::string newer = read_file(file);
    check(throws<StorageError>([&] { Cache::open(place.root); }) &&
              throws<StorageError>([&] { Cache::create(place.root); }) &&
              throws<StorageError>([&] { Cache::remove_all(place.root); }) &&
              read_file(file) == newer,
          "a cache of a newer version");
}

void test_foreign(const fs::path &work)
{
    const Place place(work, "foreign");
    const fs::path file = place.root / "cache.sqlite";
    fs::create_directories(place.root);
    Database(file, Database::Access::write).run("CREATE TABLE mine(id INTEGER)");
    for (const bool is_database : {true, false})
    {
        if (!is_database)
            write_file(file, std::string(5000, 'x'));
        const std::string before = read_file(file);
        check(throws<StorageError>([&] { Cache::open(place.root); }) &&
                  throws<StorageError>([&] { Cache::create(place.root); }) &&
                  throws<StorageError>([&] { Cache::remove_all(place.root); }) &&
                  read_file(file) == before,
              "a file of the same name that is not a cache");
    }
}

void test_damage(const fs::path &work)
{
    const Place place(work, "damage");
    const std::string expected = describe(open_trace(place.trace));
    std::unique_ptr<Cache> cache = Cache::create(place.root);
    const std::string key = cache->add(place.trace).key;
    const auto find_copy = [&]
    {
        fs::path copy;
        for (const fs::directory_entry &entry : fs::directory_iterator(place.root / key))
            copy = entry.path();
        return copy;
    };
    const std::string copy = read_file(find_copy());
    for (const std::string &damaged :
         {std::string(), copy.substr(0, copy.size() - 1), std::string(copy.size(), '\0')})
    {
        write_file(find_copy(), damaged);
        check(describe(cache->open_trace(place.trace)) == expected, "a damaged copy is used");
        check(cache->add(place.trace).built.size() == 2 && files_in(place.root).size() == 2 &&
                  cache->open_trace(place.trace).summary,
              "a damaged copy is not replaced");
    }
    fs::remove_all(place.root / key);
    check(describe(cache->open_trace(place.trace)) == expected &&
              cache->add(place.trace).built.size() == 2,
          "a copy that is gone");

    // The database itself
    cache.reset();
    const fs::path file = place.root / "cache.sqlite";
    std::string database = read_file(file);
    std::fill(database.begin() + 100, database.end(), '\xff');
    write_file(file, database);
    check(throws<StorageError>(
              [&]
              {
                  if (const std::unique_ptr<Cache> damaged = Cache::open(place.root))
                      damaged->open_trace(place.trace);
              }),
          "a damaged database");
    check(Cache::remove_all(place.root) && files_in(place.root).empty(),
          "removal of a damaged cache");
    check(Cache::create(place.root)->add(place.trace).built.size() == 2, "a new cache");
}

// Whenever a build stops, the cache is as before.
void test_cancellation(const fs::path &work)
{
    const Place place(work, "cancellation");
    write_file(place.trace, make_trace(60000));
    make_old(place.trace);
    std::unique_ptr<Cache> cache = Cache::create(place.root);
    const std::set<std::string> nothing = files_in(place.root);
    const auto start = std::chrono::steady_clock::now();
    cache->add(place.trace);
    const auto duration = std::chrono::steady_clock::now() - start;
    Cache::remove_all(place.root);

    int cancelled = 0, finished = 0;
    constexpr int rounds = 100;
    for (int round = 0; round < rounds; ++round)
    {
        Progress progress;
        if (!round)
            progress.cancel();
        std::thread user(
            [&]
            {
                std::this_thread::sleep_for(duration * round / rounds);
                progress.cancel();
            });
        bool was_cancelled = false;
        try
        {
            cache->add(place.trace, &progress);
        }
        catch (const Cancelled &)
        {
            was_cancelled = true;
        }
        user.join();
        ++(was_cancelled ? cancelled : finished);
        if (was_cancelled)
            check(cache->entries().empty() && files_in(place.root) == nothing &&
                      std::distance(fs::directory_iterator(place.root), {}) == 1,
                  "a cancelled build leaves something");
        else
            check(cache->open_trace(place.trace).summary.has_value(), "a finished build");
        Cache::remove_all(place.root);
    }
    check(cancelled > 0, "nothing was cancelled");
    std::printf("cancelled %d builds, %d finished\n", cancelled, finished);

    // Failures
    write_file(place.trace, "INS nonsense\n");
    check(throws<FormatError>([&] { cache->add(place.trace); }) && cache->entries().empty() &&
              files_in(place.root) == nothing,
          "a failed build leaves something");
}

// Several processes can index the same file at the same time.
void test_competition(const fs::path &work)
{
    const Place place(work, "competition");
    const std::string expected = describe(open_trace(place.trace));
    std::vector<std::thread> threads;
    std::vector<std::string> results(6);
    for (std::string &result : results)
        threads.emplace_back(
            [&]
            {
                try
                {
                    for (int round = 0; round < 5; ++round)
                    {
                        const std::unique_ptr<Cache> cache = Cache::create(place.root);
                        cache->add(place.trace);
                        result = describe(cache->open_trace(place.trace));
                    }
                }
                catch (const std::exception &error)
                {
                    result = error.what();
                }
            });
    for (std::thread &thread : threads)
        thread.join();
    for (const std::string &result : results)
        check(result == expected, "one of several builders: " + result.substr(0, 200));
    const std::unique_ptr<Cache> cache = Cache::open(place.root);
    check(cache && cache->entries().size() == 1, "several builders make several entries");
#ifndef _WIN32
    check(files_in(place.root).size() == 2, "several builders leave several files");
#endif
}

// Bytes of files that count as memory of this process, if the system tells.
std::optional<uint64_t> resident_files()
{
    std::ifstream status("/proc/self/status");
    std::optional<uint64_t> total;
    for (std::string name; status >> name;)
        if (uint64_t size = 0; (name == "RssFile:" || name == "RssShmem:") && status >> size)
            total = total.value_or(0) + size * 1024;
    return total;
}

void test_long_file(const fs::path &work)
{
    constexpr size_t block = size_t(1) << 20, blocks = 192;
    fs::create_directories(work);
    const fs::path path = work / "long";
    write_file(path, "start");
    fs::resize_file(path, block * blocks);
    {
        const auto file = MappedFile::open(path);
        const Bytes bytes = file->bytes();
        const std::optional<uint64_t> before = resident_files();
        uint64_t most = 0, sum = 0;
        for (size_t number = 0; number < blocks; ++number)
        {
            for (size_t at = 0; at < block; at += 4096)
                sum += bytes[number * block + at];
            file->was_read(block);
            most = std::max(most, resident_files().value_or(0));
        }
        check(sum == 's', "contents of a long file");
        check(!before || most < *before + 80 * block, "memory for a long file");
        file->release();
        check(bytes.part(0, 5).text() == "start" && !bytes[block * blocks - 1],
              "contents of released bytes");
    }
    write_file(path, "");
    MappedFile::open(path)->release();
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 3)
    {
        std::fprintf(stderr, "usage: %s FIXTURES WORK\n", argv[0]);
        return 2;
    }
    try
    {
        const fs::path fixtures = fs::u8path(argv[1]), work = fs::u8path(argv[2]);
        fs::remove_all(work);
        test_lifecycle(work);
        test_recording(work, fixtures);
        test_versions(work);
        test_foreign(work);
        test_damage(work);
        test_cancellation(work);
        test_competition(work);
        test_long_file(work);
        fs::remove_all(work);
    }
    catch (const std::exception &error)
    {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
    if (failures)
        return 1;
    std::printf("trace cache tests passed\n");
    return 0;
}
