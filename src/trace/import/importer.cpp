#include "importer.hpp"
#include "trace/file.hpp"
#include <algorithm>

namespace chernobog::trace::importing
{
namespace
{
// Instructions of a full chunk.
constexpr uint32_t chunk_instructions = uint32_t(1) << 18;
// More than any traced program has threads. Each needs memory for its state.
constexpr size_t max_sources = size_t(1) << 16;

int digit(uint8_t character)
{
    if (character >= '0' && character <= '9')
        return character - '0';
    const uint8_t lower = uint8_t(character | 0x20);
    return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
}

rxt::Config complete(rxt::Config config, SourceFormat format, const Properties &properties)
{
    config.chunk_instructions = chunk_instructions;
    config.properties.emplace_back("source-format", name_of(format));
    config.properties.insert(config.properties.end(), properties.begin(), properties.end());
    return config;
}
} // namespace

void Source::put_gap()
{
    writer_.gap(is_uncertain_ ? std::nullopt : std::optional<uint64_t>(left_out_));
    left_out_ = 0;
    is_uncertain_ = false;
}

Importer::Importer(SourceFormat format, rxt::Config config, std::string kind,
                   const Properties &properties, const Sink &sink, Progress *progress)
    : kind_(std::move(kind)), progress_(progress),
      file_(sink, complete(std::move(config), format, properties))
{
    report_.format = format;
}

Source &Importer::source(std::optional<uint64_t> number)
{
    const uint64_t context = number.value_or(rxt::unknown_context);
    if (last_ && context == last_context_)
        return *last_;
    const auto found = sources_.find(context);
    if (found != sources_.end())
        last_ = &found->second;
    else
    {
        if (sources_.size() == max_sources)
            fail_unsupported("traces of more than " + std::to_string(max_sources) + " threads");
        const std::string name =
            number ? kind_ + " " + std::to_string(*number) : "unknown " + kind_;
        last_ = &sources_.try_emplace(context, file_, name, context).first->second;
    }
    last_context_ = context;
    return *last_;
}

void Importer::leave_out_everywhere()
{
    for (auto &entry : sources_)
        entry.second.leave_out(std::nullopt);
}

void Importer::omit(const char *what, uint64_t place, uint64_t count)
{
    for (Omission &omission : report_.omissions)
        if (omission.what == what)
        {
            omission.count += count;
            return;
        }
    report_.omissions.push_back({what, count, place});
}

void Importer::advance(uint64_t position)
{
    Progress::step(progress_, position - position_);
    position_ = position;
}

std::string Importer::describe_omissions() const
{
    std::string text;
    for (const Omission &omission : report_.omissions)
        text += (text.empty() ? "" : "; ") + omission.what + ": " + std::to_string(omission.count) +
                ", the first at " + std::to_string(omission.first);
    return text;
}

ImportReport Importer::finish()
{
    if (sources_.empty())
        fail_invalid("trace without instructions");
    const std::string detail = describe_omissions();
    for (auto &entry : sources_)
    {
        rxt::LaneWriter &writer = entry.second.writer();
        report_.instructions += writer.instructions();
        writer.finish(rxt::EndReason::unknown, detail);
    }
    file_.finish();
    return std::move(report_);
}

bool Lines::next(Bytes &line)
{
    if (!rest_.size)
        return false;
    ++number_;
    const void *found = std::memchr(rest_.data, '\n', rest_.size);
    is_complete_ = found != nullptr;
    const size_t length =
        found ? size_t(static_cast<const uint8_t *>(found) - rest_.data) : rest_.size;
    line = rest_.part(0, length);
    rest_ = rest_.from(length + (found ? 1 : 0));
    // A trace may have been copied with other line ends.
    if (line.size && line[line.size - 1] == '\r')
        --line.size;
    return true;
}

bool Scanner::literal(const char *text)
{
    for (; *text; ++text, ++at_)
        if (at_ == end_ || *at_ != uint8_t(*text))
            return false;
    return true;
}

bool Scanner::hex(uint64_t &value)
{
    value = 0;
    size_t digits = 0;
    for (; at_ != end_ && digit(*at_) >= 0; ++at_, ++digits)
        value = value << 4 | uint64_t(digit(*at_));
    return digits >= 1 && digits <= 16;
}

bool Scanner::decimal(uint64_t &value)
{
    value = 0;
    const uint8_t *const start = at_;
    for (; at_ != end_ && *at_ >= '0' && *at_ <= '9'; ++at_)
    {
        const uint64_t next = uint64_t(*at_ - '0');
        if (value > (~uint64_t(0) - next) / 10)
            return false;
        value = value * 10 + next;
    }
    return at_ != start;
}

bool Scanner::bytes(std::vector<uint8_t> &out)
{
    out.clear();
    while (end_ - at_ >= 2 && digit(at_[0]) >= 0 && digit(at_[1]) >= 0)
    {
        if (out.size() == max_instruction_bytes)
            return false;
        out.push_back(uint8_t(digit(at_[0]) << 4 | digit(at_[1])));
        at_ += 2;
        if (at_ == end_ || *at_ != ' ')
            break;
        ++at_;
    }
    return true;
}

Bytes Scanner::word()
{
    const uint8_t *const start = at_;
    while (at_ != end_ && *at_ != ' ')
        ++at_;
    return {start, size_t(at_ - start)};
}

bool read_tag(Scanner &scanner, const char *name, std::optional<uint64_t> &number)
{
    number.reset();
    if (!scanner.rest().size || scanner.rest()[0] != '[')
        return true;
    uint64_t value = 0;
    if (!scanner.literal("[") || !scanner.literal(name) || !scanner.literal("=") ||
        !scanner.decimal(value) || !scanner.literal("] ") || value >= rxt::unknown_context)
        return false;
    number = value;
    return true;
}
} // namespace chernobog::trace::importing

namespace chernobog::trace
{
namespace
{
// Lines at the start of a file that can be damaged before it is rejected.
constexpr uint64_t inspected_lines = 64;
} // namespace

const char *name_of(SourceFormat format)
{
    switch (format)
    {
    case SourceFormat::user_text:
        return "user-text";
    case SourceFormat::machine_text:
        return "machine-text";
    case SourceFormat::memory_trace:
        return "memory-trace";
    default:
        return "rxt";
    }
}

std::optional<SourceFormat> detect_format(Bytes file)
{
    if (rxt::has_file_magic(file))
        return SourceFormat::rxt;
    if (importing::is_memory_trace(file))
        return SourceFormat::memory_trace;
    // Lines are short, so that a binary file is not searched for one.
    importing::Lines lines(file.part(0, std::min<size_t>(file.size, 1 << 16)));
    for (Bytes line; lines.number() < inspected_lines && lines.next(line) && lines.is_complete();)
    {
        if (importing::is_user_text(line))
            return SourceFormat::user_text;
        if (importing::is_machine_text(line))
            return SourceFormat::machine_text;
    }
    return std::nullopt;
}

ImportReport import_trace(Bytes file, SourceFormat format,
                          const std::vector<std::pair<std::string, std::string>> &properties,
                          const std::function<void(Bytes)> &sink, Progress *progress)
{
    if (progress)
        progress->start(file.size);
    switch (format)
    {
    case SourceFormat::user_text:
        return importing::import_user_text(file, properties, sink, progress);
    case SourceFormat::machine_text:
        return importing::import_machine_text(file, properties, sink, progress);
    case SourceFormat::memory_trace:
        return importing::import_memory_trace(file, properties, sink, progress);
    default:
        fail_unsupported("import of a recording");
    }
}

SourceFormat require_format(Bytes file)
{
    const std::optional<SourceFormat> format = detect_format(file);
    if (!format)
        throw FormatError(FormatError::Kind::invalid, "not a recording or a trace of RAX");
    return *format;
}

OpenTrace open_trace(const std::filesystem::path &path, Progress *progress)
{
    return open_trace(MappedFile::open(path), progress);
}

OpenTrace open_trace(const std::shared_ptr<const MappedFile> &file, Progress *progress)
{
    const SourceFormat format = require_format(file->bytes());
    OpenTrace trace;
    if (format == SourceFormat::rxt)
    {
        trace.store = std::make_shared<const Store>(file);
        return trace;
    }
    const auto memory = std::make_shared<std::vector<uint8_t>>();
    const auto sink = [&](Bytes bytes)
    {
        memory->insert(memory->end(), bytes.begin(), bytes.end());
        file->release();
    };
    trace.report = import_trace(file->bytes(), format, {}, sink, progress);
    trace.store = std::make_shared<const Store>(memory, Bytes(memory->data(), memory->size()));
    return trace;
}
} // namespace chernobog::trace
