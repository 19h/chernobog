#include "file.hpp"
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace chernobog::trace
{
namespace
{
#ifdef _WIN32
struct Handle
{
    HANDLE value;
    ~Handle()
    {
        if (value && value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
};

[[noreturn]] void fail(const std::filesystem::path &path)
{
    const DWORD code = GetLastError();
    throw std::system_error(int(code), std::system_category(), path.u8string());
}

Bytes map(const std::filesystem::path &path)
{
    // The recorder can still be writing.
    const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const Handle file{CreateFileW(path.c_str(), GENERIC_READ, sharing, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr)};
    LARGE_INTEGER size{};
    if (file.value == INVALID_HANDLE_VALUE || !GetFileSizeEx(file.value, &size))
        fail(path);
    if (!size.QuadPart)
        return {};
    if (uint64_t(size.QuadPart) > std::numeric_limits<size_t>::max())
        throw std::system_error(ERROR_FILE_TOO_LARGE, std::system_category(), path.u8string());
    const Handle mapping{CreateFileMappingW(file.value, nullptr, PAGE_READONLY, size.HighPart,
                                            size.LowPart, nullptr)};
    if (!mapping.value)
        fail(path);
    const void *const view =
        MapViewOfFile(mapping.value, FILE_MAP_READ, 0, 0, size_t(size.QuadPart));
    if (!view)
        fail(path);
    return {view, size_t(size.QuadPart)};
}
#else
struct Descriptor
{
    int value;
    ~Descriptor()
    {
        if (value >= 0)
            close(value);
    }
};

[[noreturn]] void fail(const std::filesystem::path &path, int code)
{
    throw std::system_error(code, std::generic_category(), path.u8string());
}

Bytes map(const std::filesystem::path &path)
{
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    struct stat status{};
    if (file.value < 0 || fstat(file.value, &status))
        fail(path, errno);
    if (S_ISDIR(status.st_mode))
        fail(path, EISDIR);
    // A pipe has no contents that could be mapped.
    if (!S_ISREG(status.st_mode))
        fail(path, ENODEV);
    if (!status.st_size)
        return {};
    if (uint64_t(status.st_size) > std::numeric_limits<size_t>::max())
        fail(path, EFBIG);
    const size_t size = size_t(status.st_size);
    const void *const view = mmap(nullptr, size, PROT_READ, MAP_SHARED, file.value, 0);
    if (view == MAP_FAILED)
        fail(path, errno);
    return {view, size};
}
#endif
} // namespace

FileState FileState::read(const std::filesystem::path &path)
{
    return {uint64_t(std::filesystem::file_size(path)), std::filesystem::last_write_time(path)};
}

std::optional<FileState> FileState::find(const std::filesystem::path &path)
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

bool FileState::is_settled() const
{
    return std::filesystem::file_time_type::clock::now() - modified >= std::chrono::seconds(2);
}

std::string full_name(const std::filesystem::path &path)
{
    std::error_code failure;
    std::filesystem::path full =
        std::filesystem::weakly_canonical(std::filesystem::absolute(path), failure);
    if (failure)
        full = std::filesystem::absolute(path).lexically_normal();
    return full.u8string();
}

std::filesystem::path UserPlaces::variable(const char *name)
{
#ifdef _WIN32
    const wchar_t *value = _wgetenv(std::filesystem::u8path(name).c_str());
#else
    const char *value = std::getenv(name);
#endif
    return value ? std::filesystem::path(value) : std::filesystem::path();
}

namespace
{
#ifndef _WIN32
// A directory below that of the user.
std::filesystem::path below_home(const char *name)
{
    const std::filesystem::path home = UserPlaces::variable("HOME");
    return home.is_absolute() ? home / name : std::filesystem::path();
}
#endif
} // namespace

std::filesystem::path UserPlaces::caches()
{
#if defined(_WIN32)
    const std::filesystem::path place = variable("LOCALAPPDATA");
    return place.is_absolute() ? place : std::filesystem::path();
#elif defined(__APPLE__)
    return below_home("Library/Caches");
#else
    // The XDG standard says that a relative path does not count.
    const std::filesystem::path place = variable("XDG_CACHE_HOME");
    return place.is_absolute() ? place : below_home(".cache");
#endif
}

std::filesystem::path UserPlaces::data()
{
#if defined(_WIN32)
    return caches();
#elif defined(__APPLE__)
    return below_home("Library/Application Support");
#else
    const std::filesystem::path place = variable("XDG_DATA_HOME");
    return place.is_absolute() ? place : below_home(".local/share");
#endif
}

NewFile::NewFile(std::filesystem::path target) : target_(std::move(target)), partial_(target_)
{
    partial_ += ".partial";
    errno = 0;
    file_ = std::make_unique<std::ofstream>(partial_, std::ios::binary | std::ios::trunc);
    check();
}

NewFile::~NewFile()
{
    if (committed_)
        return;
    file_->close();
    std::error_code ignored;
    std::filesystem::remove(partial_, ignored);
}

void NewFile::check() const
{
    if (!*file_)
        throw std::system_error(errno ? errno : EIO, std::generic_category(), target_.u8string());
}

void NewFile::write(Bytes bytes)
{
    errno = 0;
    file_->write(reinterpret_cast<const char *>(bytes.data), std::streamsize(bytes.size));
    check();
}

void NewFile::commit()
{
    errno = 0;
    file_->close();
    check();
    std::filesystem::rename(partial_, target_);
    committed_ = true;
}

std::shared_ptr<const MappedFile> MappedFile::open(const std::filesystem::path &path)
{
    return std::shared_ptr<const MappedFile>(new MappedFile(map(path)));
}

MappedFile::~MappedFile()
{
    if (!bytes_.data)
        return;
#ifdef _WIN32
    UnmapViewOfFile(bytes_.data);
#else
    munmap(const_cast<uint8_t *>(bytes_.data), bytes_.size);
#endif
}

void MappedFile::release() const
{
    unreleased_ = 0;
    if (!bytes_.data)
        return;
    void *const start = const_cast<uint8_t *>(bytes_.data);
#ifdef _WIN32
    // Pages that are not locked leave the working set, which counts as an error.
    VirtualUnlock(start, bytes_.size);
#else
    madvise(start, bytes_.size, MADV_DONTNEED);
#endif
}

void MappedFile::was_read(size_t bytes) const
{
    constexpr size_t most_unreleased = size_t(64) << 20;
    if (unreleased_.fetch_add(bytes) + bytes >= most_unreleased)
        release();
}
} // namespace chernobog::trace
