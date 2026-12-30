#include "file.hpp"
#include <cerrno>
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

NewFile::NewFile(std::filesystem::path target) : target_(std::move(target)), partial_(target_)
{
    partial_ += ".partial";
    errno = 0;
    file_.open(partial_, std::ios::binary | std::ios::trunc);
    check();
}

NewFile::~NewFile()
{
    if (committed_)
        return;
    file_.close();
    std::error_code ignored;
    std::filesystem::remove(partial_, ignored);
}

void NewFile::check() const
{
    if (!file_)
        throw std::system_error(errno ? errno : EIO, std::generic_category(), target_.u8string());
}

void NewFile::write(Bytes bytes)
{
    errno = 0;
    file_.write(reinterpret_cast<const char *>(bytes.data), std::streamsize(bytes.size));
    check();
}

void NewFile::commit()
{
    errno = 0;
    file_.close();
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
} // namespace chernobog::trace
