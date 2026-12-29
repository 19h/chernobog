#pragma once
#include "trace/import.hpp"
#include "trace/rxt/writer.hpp"

namespace chernobog::trace::importing
{
using Sink = std::function<void(Bytes)>;
using Properties = std::vector<std::pair<std::string, std::string>>;

// Instructions that one origin has logged in their order.
class Source
{
  public:
    Source(rxt::RecordingWriter &file, const std::string &name, uint64_t context)
        : writer_(file, name, context)
    {
    }
    // Something between the instructions is not in the recording. Its number of
    // instructions is given if it is known.
    void leave_out(std::optional<uint64_t> instructions)
    {
        if (instructions)
            left_out_ += *instructions;
        else
            is_uncertain_ = true;
    }
    void forget_registers() { writer_.forget_registers(); }
    // The writer after everything that was left out.
    rxt::LaneWriter &writer()
    {
        if (left_out_ || is_uncertain_)
            put_gap();
        return writer_;
    }

  private:
    void put_gap();

    rxt::LaneWriter writer_;
    uint64_t left_out_ = 0;
    bool is_uncertain_ = false;
};

// What the importers of all formats share.
class Importer
{
  public:
    // `kind` names the origins, such as "thread".
    Importer(SourceFormat format, rxt::Config config, std::string kind,
             const Properties &properties, const Sink &sink, Progress *progress);

    // The source of a thread or CPU. Without a number, the trace did not tell
    // which one ran.
    Source &source(std::optional<uint64_t> number);
    // For parts that can belong to every source.
    void leave_out_everywhere();
    // Counts a part that is not in the recording.
    void omit(const char *what, uint64_t place, uint64_t count = 1);
    // Reports that the input was read up to `position`.
    void advance(uint64_t position);
    ImportReport finish();

  private:
    std::string describe_omissions() const;

    std::string kind_;
    Progress *progress_;
    rxt::RecordingWriter file_;
    // By their context. The one that was used last is likely to be next.
    std::map<uint64_t, Source> sources_;
    uint64_t last_context_ = 0;
    Source *last_ = nullptr;
    uint64_t position_ = 0;
    ImportReport report_;
};

// The input as lines without their ends. The last line is only complete when
// it has an end.
class Lines
{
  public:
    explicit Lines(Bytes file) : rest_(file), size_(file.size) {}
    // Returns false at the end of the file.
    bool next(Bytes &line);
    // Number of the current line, counted from one.
    uint64_t number() const { return number_; }
    bool is_complete() const { return is_complete_; }
    // Where the next line starts.
    uint64_t position() const { return size_ - rest_.size; }

  private:
    Bytes rest_;
    uint64_t size_;
    uint64_t number_ = 0;
    bool is_complete_ = true;
};

// Reads parts of a line. Functions that return false leave it unspecified how
// much they have read.
class Scanner
{
  public:
    explicit Scanner(Bytes line) : at_(line.begin()), end_(line.end()) {}

    bool empty() const { return at_ == end_; }
    void skip_spaces()
    {
        while (at_ != end_ && *at_ == ' ')
            ++at_;
    }
    bool literal(const char *text);
    // Hexadecimal digits, one to 16.
    bool hex(uint64_t &value);
    // The same after "0x".
    bool prefixed_hex(uint64_t &value) { return literal("0x") && hex(value); }
    bool decimal(uint64_t &value);
    // Two digits for each byte with one space between them. At most
    // `max_instruction_bytes`.
    bool bytes(std::vector<uint8_t> &out);
    // Everything up to a space.
    Bytes word();
    Bytes rest() const { return {at_, size_t(end_ - at_)}; }

  private:
    const uint8_t *at_;
    const uint8_t *end_;
};
constexpr size_t max_instruction_bytes = 15;

// Reads "[name=N] " in front of a line, which most traces do not have. Returns
// false when it is damaged.
bool read_tag(Scanner &scanner, const char *name, std::optional<uint64_t> &number);

// Whether the start of a file has a line of the format.
bool is_user_text(Bytes line);
bool is_machine_text(Bytes line);
bool is_memory_trace(Bytes file);

ImportReport import_user_text(Bytes file, const Properties &properties, const Sink &sink,
                              Progress *progress);
ImportReport import_machine_text(Bytes file, const Properties &properties, const Sink &sink,
                                 Progress *progress);
ImportReport import_memory_trace(Bytes file, const Properties &properties, const Sink &sink,
                                 Progress *progress);
} // namespace chernobog::trace::importing
