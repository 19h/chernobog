#pragma once
#include "bytes.hpp"
#include <atomic>
#include <filesystem>
#include <iosfwd>
#include <memory>
#include <optional>
#include <string>

namespace chernobog::trace
{
// Tells without reading a file whether it was changed.
struct FileState
{
    uint64_t bytes = 0;
    std::filesystem::file_time_type modified;

    // Throws std::system_error.
    static FileState read(const std::filesystem::path &path);
    // Nothing when the file cannot be found.
    static std::optional<FileState> find(const std::filesystem::path &path);

    uint64_t time() const { return uint64_t(modified.time_since_epoch().count()); }
    // Several changes in a row can have the same time.
    bool is_settled() const;
    bool operator==(const FileState &other) const
    {
        return bytes == other.bytes && modified == other.modified;
    }
};

// The same text for every way to name a file, even a missing one.
std::string full_name(const std::filesystem::path &path);

// The directories in which programs keep files of this user: those that can be
// made again, and those that cannot. Empty when the system does not tell.
struct UserPlaces
{
    static std::filesystem::path caches();
    static std::filesystem::path data();
    // The value of an environment variable, or empty.
    static std::filesystem::path variable(const char *name);
};

// A file that gets its name when it is complete. Before that, ".partial" is
// appended, so that a failure leaves nothing behind that looks complete. All
// functions throw std::system_error.
class NewFile
{
  public:
    explicit NewFile(std::filesystem::path target);
    // Removes the file unless it was committed.
    ~NewFile();
    NewFile(const NewFile &) = delete;
    NewFile &operator=(const NewFile &) = delete;

    void write(Bytes bytes);
    // Replaces an older file of the same name.
    void commit();

  private:
    void check() const;

    std::filesystem::path target_, partial_;
    // <fstream> cannot be included after the headers of IDA, which rename the
    // functions of C that it uses on some systems.
    std::unique_ptr<std::ofstream> file_;
    bool committed_ = false;
};

// The contents of a file, read by the system where they are used. They must
// not be shortened while they are open.
class MappedFile
{
  public:
    // Throws std::system_error.
    static std::shared_ptr<const MappedFile> open(const std::filesystem::path &path);
    ~MappedFile();
    MappedFile(const MappedFile &) = delete;
    MappedFile &operator=(const MappedFile &) = delete;

    Bytes bytes() const { return bytes_; }

    // What was read counts as memory of the process until the system needs the
    // memory for something else. This gives it back. All bytes can still be
    // used, and usually come from the system's cache of files.
    void release() const;
    // Tells that so many bytes were read. Releases them before they become too
    // many. Any thread can call this.
    void was_read(size_t bytes) const;

  private:
    explicit MappedFile(Bytes bytes) : bytes_(bytes) {}

    Bytes bytes_;
    mutable std::atomic<size_t> unreleased_{0};
};
} // namespace chernobog::trace
