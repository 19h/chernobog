#pragma once
#include "trace/output.hpp"
#include "trace/sha256.hpp"
#include <memory>
#include <utility>

// The container of the recording format `.rxt`, draft version 0.1: a file
// header followed by pages, each with a digest and separately packed streams.
namespace chernobog::trace::rxt
{
constexpr size_t file_header_size = 32;
constexpr size_t page_header_size = 64;
// Largest unpacked stream that a reader accepts.
constexpr size_t max_stream = size_t(1) << 28;

// The version that is read and written.
std::string format_version();
// Whether a file starts like a recording of any version.
bool has_file_magic(Bytes file);
// Rejects other files, other versions and features that are not known.
void check_file_header(Bytes file);

enum class PageKind : uint8_t
{
    config = 1,
    lane = 2,
    code = 3,
    chunk = 4,
    index = 5,
    lane_end = 6,
    directory = 7,
    contents = 8
};

struct PageHeader
{
    uint8_t kind = 0;
    // A reader that does not know the kind has to reject the recording.
    bool mandatory = false;
    uint32_t lane = 0;
    uint32_t streams = 0;
    // Bytes after the header.
    uint64_t length = 0;
    // Meaning depends on the kind, such as the first instruction of a chunk.
    uint64_t base = 0;
    Digest digest{};

    static PageHeader decode(Bytes bytes);
};

// The unpacked bytes of a stream. They refer to the file when the stream is
// stored as it is.
class Stream
{
  public:
    Stream() = default;
    explicit Stream(Bytes bytes) : bytes_(bytes) {}
    Stream(std::unique_ptr<uint8_t[]> memory, size_t size)
        : memory_(std::move(memory)), bytes_(memory_.get(), size)
    {
    }
    Bytes bytes() const { return bytes_; }
    Cursor cursor() const { return Cursor(bytes_); }

  private:
    std::unique_ptr<uint8_t[]> memory_;
    Bytes bytes_;
};

// A page whose streams are unpacked on request. It refers to the file.
class Page
{
  public:
    // Reads the page at the start of `bytes` without checking its digest.
    static Page parse(Bytes bytes);
    // Whether the page at the start of `bytes` matches its digest.
    static bool is_intact(Bytes bytes);

    const PageHeader &header() const { return header_; }
    // Empty when the page has no such stream.
    Stream stream(uint16_t id) const;

  private:
    struct Entry
    {
        uint16_t id;
        bool packed;
        size_t unpacked;
        Bytes bytes;
    };
    PageHeader header_;
    std::vector<Entry> streams_;
};

// The header of a file without special features.
std::vector<uint8_t> encode_file_header();

// Puts a page together.
class PageBuilder
{
  public:
    PageBuilder(PageKind kind, uint32_t lane, uint64_t base) : kind_(kind), lane_(lane), base_(base)
    {
    }
    PageKind kind() const { return kind_; }
    uint32_t lane() const { return lane_; }
    uint64_t base() const { return base_; }

    // Adds a stream, unless it is empty.
    void stream(uint16_t id, Output bytes);
    // The page with its digest.
    std::vector<uint8_t> seal() const;

  private:
    PageKind kind_;
    uint32_t lane_;
    uint64_t base_;
    std::vector<std::pair<uint16_t, Output>> streams_;
};
} // namespace chernobog::trace::rxt
