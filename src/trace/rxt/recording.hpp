#pragma once
#include "index.hpp"
#include "trace/file.hpp"
#include <functional>

namespace chernobog::trace::rxt
{
// Where a page is in the file.
struct PageRef
{
    uint64_t offset = 0;
    // Bytes including the header.
    uint64_t length = 0;
    // See `PageKind`. Newer recorders may use others.
    uint8_t kind = 0;
    uint32_t lane = 0;
    uint64_t base = 0;
};

// The pages of a recording in the order of the file.
struct Directory
{
    std::vector<PageRef> pages;
    // SHA-256 of the digests of all pages. It identifies the recording by its
    // content.
    Digest identity{};
    // End of the last page.
    uint64_t end = 0;
    // Whether the recorder has written the directory, which it does last.
    bool finished = false;
};

// Where a lane separated from another one, as after a process fork. It
// continues with the contexts, registers and first forms of its origin.
struct Origin
{
    uint32_t lane = 0;
    // Instructions of the origin that precede the separation.
    uint64_t instruction = 0;
    uint64_t forms = 0;
};

enum class EndReason : uint8_t
{
    // The recorder was asked to finish.
    completed = 1,
    end_address = 2,
    instruction_limit = 3,
    size_limit = 4,
    window_limit = 5,
    cancelled = 6,
    guest_exit = 7,
    // The recorder failed. Everything before the end is valid.
    failed = 8,
    never_triggered = 9,
    // Execution continued in a way that cannot be recorded.
    unsupported = 10,
    // The recording was made from a trace that does not tell why it ends, so
    // that a part may be missing.
    unknown = 11
};
// Whether a lane that ended like this has all instructions that were asked for.
bool is_complete(EndReason reason);

struct LaneEnd
{
    EndReason reason = EndReason::completed;
    uint64_t instructions = 0;
    // Including those of the origin.
    uint64_t forms = 0;
    uint64_t chunks = 0;
    // Instructions that ran but were not recorded, where that is known.
    std::optional<uint64_t> omitted;
    // For people, such as an exit status or an error.
    std::string detail;
};

// A sequence of instructions with an exact order.
struct Lane
{
    uint32_t id = 0;
    std::string name;
    std::optional<Origin> origin;
    // Missing when the recorder was interrupted.
    std::optional<LaneEnd> end;
    std::vector<PageRef> code, chunks, indexes, contents;

    // The chunk that contains an instruction, counted from the start of the
    // lane. The last chunk also answers for later instructions.
    std::optional<size_t> chunk_of(uint64_t instruction) const;
    // The page that has a byte of the contents of memory if any page does. Null
    // when there is none. See `ContentsReader`.
    const PageRef *contents_page(uint64_t offset) const;
};

// An opened recording. It refers to the bytes of the file, usually a mapping,
// and reads only the pages that a query needs. Every function throws
// FormatError when the file is damaged.
class Recording
{
  public:
    // `mapped` learns which bytes were read, if they belong to a file. It has to
    // exist as long as the recording.
    static Recording open(Bytes file, const MappedFile *mapped = nullptr);

    // The whole file.
    Bytes file() const { return file_; }
    const Config &config() const { return config_; }
    const Directory &directory() const { return directory_; }
    // In ascending order of their identifiers.
    const std::vector<Lane> &lanes() const { return lanes_; }
    const Lane *find_lane(uint32_t id) const;
    // Whether every lane was recorded to its end. A recorder that finishes
    // writes at least one lane.
    bool is_complete() const;

    // The forms of every lane, starting with those of its origin.
    AllForms forms() const;
    Chunk chunk(const Lane &lane, size_t number) const;
    // The indexes of a lane. Chunks that an interrupted recorder has not
    // indexed are read instead.
    std::vector<Index> index(const Lane &lane) const;
    // The bytes that the chunks of an index of the lane have used. `group` is
    // its number.
    UsedBytes used_bytes(const Lane &lane, size_t group, const Index &index) const;
    // Reads a page and checks its digest.
    Page load(const PageRef &page) const;

    // Checks every digest and restores every instruction. `progress` gets the
    // number of restored instructions and returns whether to go on. Returns
    // false when it did not.
    bool verify(const std::function<bool(uint64_t)> &progress) const;

  private:
    void add_page(const PageRef &page, std::map<uint32_t, Lane> &lanes) const;
    // The position in `lanes_` of the lane from which another one has separated.
    size_t find_origin(const Lane &lane) const;
    // Positions in `lanes_` in an order in which every lane follows its origin.
    std::vector<size_t> origins_first() const;

    Bytes file_;
    const MappedFile *mapped_ = nullptr;
    Config config_;
    Directory directory_;
    std::vector<Lane> lanes_;
};
} // namespace chernobog::trace::rxt
