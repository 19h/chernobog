#pragma once
#include "file.hpp"
#include "progress.hpp"
#include "store.hpp"
#include "summary.hpp"
#include <filesystem>
#include <string>
#include <vector>

// Older traces of RAX. They are turned into a recording, so that everything
// else has to know only one format. The recording contains what the trace says
// and marks the rest as unavailable.
namespace chernobog::trace
{
// Caches store these numbers.
enum class SourceFormat : uint8_t
{
    // A recording.
    rxt = 0,
    // Text from `rax-user --trace`: addresses and bytes of instructions.
    user_text = 1,
    // Text from `rax --trace`: x86 instructions with changed registers.
    machine_text = 2,
    // Binary file from `rax-user --mem-trace`: addresses of x86 instructions
    // and their memory accesses.
    memory_trace = 3
};
// A short name for output, such as "user-text".
const char *name_of(SourceFormat format);
// Recognizes a file by its start.
std::optional<SourceFormat> detect_format(Bytes file);
// The same, but throws FormatError for other files.
SourceFormat require_format(Bytes file);

// A part of a trace that is not in the recording.
struct Omission
{
    // What the parts have in common, such as "lines that are not understood".
    std::string what;
    uint64_t count = 0;
    // Number of the first line or record, counted from one.
    uint64_t first = 0;
};

struct ImportReport
{
    SourceFormat format = SourceFormat::rxt;
    uint64_t instructions = 0;
    std::vector<Omission> omissions;
};

// Turns an older trace into a recording and gives its bytes to `sink` in their
// order. The same trace always makes the same recording. `properties` are added
// to those that describe the source. Progress counts the bytes of the trace.
// Throws FormatError when nothing in the file is understood.
ImportReport import_trace(Bytes file, SourceFormat format,
                          const std::vector<std::pair<std::string, std::string>> &properties,
                          const std::function<void(Bytes)> &sink, Progress *progress);

// A recording, or an older trace that was converted.
struct OpenTrace
{
    std::shared_ptr<const Store> store;
    // Its format is `SourceFormat::rxt` when nothing had to be imported.
    ImportReport report;
    // Missing unless it was read from a cache.
    std::optional<Summary> summary;
    // Something about the file that the user should know, or empty.
    std::string warning;
};
// Converts an older trace in memory. Throws std::system_error when the file
// cannot be read, and FormatError when it is damaged or has an unknown format.
OpenTrace open_trace(const std::filesystem::path &path, Progress *progress = nullptr);
OpenTrace open_trace(const std::shared_ptr<const MappedFile> &file, Progress *progress = nullptr);
} // namespace chernobog::trace
