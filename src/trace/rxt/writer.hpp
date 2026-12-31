#pragma once
#include "recording.hpp"
#include "shadow.hpp"
#include <string>
#include <unordered_map>

// Writes recordings that are made from other traces. RAX has an encoder of its
// own, which finds rules for the values and packs the pages. This one stores
// what a trace contains and nothing else.
namespace chernobog::trace::rxt
{
// Puts pages into a file and lists them in its directory.
class RecordingWriter
{
  public:
    // Gets the bytes of the file in their order.
    using Sink = std::function<void(Bytes)>;

    RecordingWriter(Sink sink, const Config &config);
    const Config &config() const { return config_; }
    // The number of the next lane.
    uint32_t add_lane() { return lanes_++; }
    // Returns the bytes of the page.
    std::vector<uint8_t> append(const PageBuilder &page);
    // Completes the file.
    void finish();

  private:
    Sink sink_;
    Config config_;
    uint32_t lanes_ = 0;
    uint64_t end_ = 0, pages_ = 0;
    Output kinds_, page_lanes_, lengths_, bases_;
    Sha256 identity_;
};

// Collects the instructions of a lane.
class LaneWriter
{
  public:
    // `context` runs first. A lane with an origin has its own forms and registers.
    LaneWriter(RecordingWriter &file, const std::string &name, uint64_t context,
               const std::optional<Origin> &origin = std::nullopt);
    // Its number.
    uint32_t number() const { return lane_; }

    // The number of a static instruction for `instruction`.
    uint32_t site(uint64_t address, uint8_t mode, Bytes bytes);

    // Before the next instruction, memory got these contents.
    void memory(uint64_t address, Bytes bytes);
    // The same with contents that were not observed.
    void memory_unknown(uint64_t address, uint64_t length);
    // Execution was left out, with this number of instructions if it is known.
    void gap(std::optional<uint64_t> instructions);
    // Another context goes on, with the registers that it had. They are not known
    // when it has not run before.
    void switch_to(uint64_t context);
    // Registers may have changed, so that none is known any more.
    void forget_registers();
    // Something that `decode_system_event` reads, with a code from
    // `EventCode::first_optional` on.
    void system_event(uint16_t code, Output payload)
    {
        add_event(EventCode(code), std::move(payload));
    }

    // These describe the next instruction in the order of its effects. An
    // access whose contents are known has at most eight bytes. No access wraps
    // around the end of the address space.
    void access(bool write, uint64_t address, unsigned size, uint64_t value);
    void unknown_access(bool write, uint64_t address, uint64_t length);
    void change(uint16_t cell, uint64_t value);
    void instruction(uint32_t site);

    uint64_t instructions() const { return base_ + path_.size(); }
    // Ends the lane. Effects without an instruction must not be left. `omitted` are the
    // instructions that ran and are not in the lane, if that is known.
    void finish(EndReason reason, const std::string &detail,
                const std::optional<uint64_t> &omitted = std::nullopt);

  private:
    struct Site
    {
        uint64_t address;
        uint8_t mode;
        std::vector<uint8_t> bytes;
    };
    struct Access
    {
        uint64_t address, length, value;
        bool write, known;
    };
    struct Change
    {
        uint16_t cell;
        uint64_t value;
    };
    struct PendingEvent
    {
        uint32_t position;
        EventCode code;
        Output payload;
    };
    // Values of a form that its rule does not supply.
    struct StoredValues
    {
        std::vector<uint64_t> values;
        std::vector<uint32_t> misses;
    };
    // What happened to a form in the current chunk.
    struct Use
    {
        uint32_t executions = 0;
        std::vector<StoredValues> slots;
    };
    // What happened to a memory page in the current chunk.
    struct PageUse
    {
        // See `MemoryPage`.
        uint8_t uses = 0;
        PageBits bytes{};
    };

    std::string form_key(uint32_t site) const;
    uint32_t find_form(uint32_t site);
    void add_event(EventCode code, Output payload);
    // Makes events of the accesses of the next instruction.
    void transfer_accesses();
    void use_pages(uint64_t address, uint64_t length, uint8_t uses);
    // The same for contents that are not known, so that the range can be long.
    void use_unknown_pages(uint64_t address, uint64_t length, uint8_t uses);
    void flush();
    // Returns the local number of every form that occurs.
    std::unordered_map<uint32_t, uint32_t> put_path(PageBuilder &page) const;
    void put_events(PageBuilder &page);
    void put_values(PageBuilder &page, const std::vector<uint32_t> &local_forms);
    void put_pages(PageBuilder &page) const;
    void start_chunk();

    RecordingWriter &file_;
    uint32_t lane_;
    uint64_t context_;
    std::vector<RegisterClass> classes_;

    std::vector<Site> sites_;
    // The site that was used last at an address, and all sites by their key.
    std::unordered_map<uint64_t, uint32_t> latest_;
    std::unordered_map<std::string, uint32_t> site_numbers_;
    std::vector<NewForm> forms_;
    size_t written_forms_ = 0;
    // The form of a site without effects, and the others by their key.
    std::vector<uint32_t> plain_forms_;
    std::unordered_map<std::string, uint32_t> form_numbers_;

    // The next instruction.
    std::vector<Access> accesses_;
    std::vector<Change> changes_;

    // The current chunk.
    uint64_t base_ = 0;
    std::vector<uint32_t> path_;
    std::vector<Use> uses_;
    std::vector<PendingEvent> events_;
    std::map<uint64_t, PageUse> pages_;
    bool barrier_ = false;
    size_t weight_ = 0;
    Shadow shadow_;
    Registers registers_;
    // The contexts of the chunk, with their registers at its start.
    std::vector<std::pair<uint64_t, Registers>> contexts_;
    // The registers of contexts that do not run now.
    std::map<uint64_t, Registers> waiting_;

    uint64_t chunks_ = 0;
    IndexBuilder index_{0};
};
} // namespace chernobog::trace::rxt
