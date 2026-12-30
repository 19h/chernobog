#include "importer.hpp"
#include "trace/rxt/system.hpp"
#include <algorithm>

// A file has a header of 16 bytes: "RAXTRC1\n", a version and an instruction
// set. Records of 32 bytes follow: tag, size, length of a name (2 bytes),
// address, value, address of the instruction (8 bytes each) and thread (4
// bytes). A map has its permissions as size, its end as value, and its name
// behind it.
//
// Accesses follow the record of their instruction, which has no bytes. A value
// has at most eight bytes, even when the access was larger.
//
// A snapshot is followed by all maps that there are. There is one whenever a
// thread starts, so that nothing tells when maps have changed since.
namespace chernobog::trace::importing
{
namespace
{
constexpr char magic[] = "RAXTRC1\n";
constexpr size_t header_size = 16, record_size = 32;
constexpr uint32_t known_version = 1, x86 = 1;

enum : uint8_t
{
    read_tag_code = 1,
    write_tag_code = 2,
    map_tag_code = 3,
    instruction_tag_code = 4,
    snapshot_tag_code = 5
};

struct Record
{
    uint8_t tag, size;
    uint16_t name;
    uint64_t address, value, instruction;
    uint32_t thread;

    static Record decode(Bytes bytes)
    {
        Cursor cursor(bytes);
        Record record;
        record.tag = cursor.u8();
        record.size = cursor.u8();
        record.name = cursor.u16();
        record.address = cursor.u64();
        record.value = cursor.u64();
        record.instruction = cursor.u64();
        record.thread = cursor.u32();
        return record;
    }
    bool is_access() const { return tag == read_tag_code || tag == write_tag_code; }
};

// Writes each instruction when all of its accesses were read.
class MemoryImport
{
  public:
    MemoryImport(rxt::Config config, const Properties &properties, const Sink &sink,
                 Progress *progress)
        : importer_(SourceFormat::memory_trace, std::move(config), "thread", properties, sink,
                    progress)
    {
    }

    void snapshot()
    {
        finish_snapshot();
        snapshot_.emplace();
    }
    void map(const Record &record, std::string name, uint64_t number)
    {
        if (record.value <= record.address)
            return omit("maps that are not understood", number);
        // The names of files can have another encoding, which a recording does
        // not allow.
        if (!is_utf8({name.data(), name.size()}))
            std::replace_if(
                name.begin(), name.end(), [](char character) { return uint8_t(character) >= 0x80; },
                '?');
        // One without a snapshot belongs to what is there.
        if (!snapshot_)
            snapshot_ = maps_;
        constexpr uint8_t known_access =
            rxt::access::read | rxt::access::write | rxt::access::execute;
        snapshot_->push_back({record.address, record.value - record.address,
                              uint8_t(record.size & known_access), std::nullopt, std::move(name)});
    }
    void instruction(const Record &record)
    {
        finish_snapshot();
        Thread &thread = find(record.thread);
        write(thread);
        thread.waiting = record.address;
    }
    void access(const Record &record, uint64_t number)
    {
        const bool is_write = record.tag == write_tag_code;
        const unsigned known = record.size < 8 ? record.size : 8;
        const uint64_t rest = record.address + known;
        if (!record.size || record.address + record.size < record.address)
            return lose_record("records that are not understood", number);
        finish_snapshot();
        Thread &thread = find(record.thread);
        rxt::LaneWriter &writer = thread.source->writer();
        if (thread.waiting && *thread.waiting == record.instruction)
        {
            writer.access(is_write, record.address, known, record.value);
            if (record.size > known)
                writer.unknown_access(is_write, rest, record.size - known);
            return;
        }
        // The contents of memory are right, but the recording has no
        // instruction to which the access belongs.
        importer_.omit("accesses without their instruction", number);
        write(thread);
        uint8_t bytes[8];
        store_little64(bytes, record.value);
        writer.memory(record.address, {bytes, known});
        if (is_write && record.size > known)
            writer.memory_unknown(rest, record.size - known);
    }
    void omit(const char *what, uint64_t number) { importer_.omit(what, number); }
    void lose_record(const char *what, uint64_t number)
    {
        importer_.omit(what, number);
        write_all();
        importer_.leave_out_everywhere();
    }
    void advance(uint64_t position) { importer_.advance(position); }
    ImportReport finish()
    {
        finish_snapshot();
        write_all();
        return importer_.finish();
    }

  private:
    struct Thread
    {
        Source *source = nullptr;
        // The address of an instruction that is not written yet.
        std::optional<uint64_t> waiting;
    };

    Thread &find(uint32_t number)
    {
        Thread &thread = threads_[number];
        if (thread.source)
            return thread;
        // Zero stands for threads that were not told apart.
        thread.source = &importer_.source(number ? std::optional<uint64_t>(number) : std::nullopt);
        for (const rxt::MapEvent &map : maps_)
            write_map(thread.source->writer(), map);
        return thread;
    }
    static void write_map(rxt::LaneWriter &writer, const rxt::MapEvent &map)
    {
        Output event;
        event.varint(map.address);
        event.varint(map.length);
        event.varint(map.access);
        // Its position in the file is not known.
        event.varint(0);
        event.text(map.name);
        writer.system_event(rxt::system_code::mapped, std::move(event));
    }
    static void write_unmap(rxt::LaneWriter &writer, const rxt::MapEvent &map)
    {
        Output event;
        event.varint(map.address);
        event.varint(map.length);
        writer.system_event(rxt::system_code::unmapped, std::move(event));
    }
    // Tells every thread what is different now.
    void finish_snapshot()
    {
        if (!snapshot_)
            return;
        const auto is_in = [](const std::vector<rxt::MapEvent> &maps, const rxt::MapEvent &wanted)
        {
            return std::any_of(maps.begin(), maps.end(),
                               [&](const rxt::MapEvent &map)
                               {
                                   return map.address == wanted.address &&
                                          map.length == wanted.length &&
                                          map.access == wanted.access && map.name == wanted.name;
                               });
        };
        write_all();
        for (auto &entry : threads_)
        {
            rxt::LaneWriter &writer = entry.second.source->writer();
            for (const rxt::MapEvent &map : maps_)
                if (!is_in(*snapshot_, map))
                    write_unmap(writer, map);
            for (const rxt::MapEvent &map : *snapshot_)
                if (!is_in(maps_, map))
                    write_map(writer, map);
        }
        maps_ = std::move(*snapshot_);
        snapshot_.reset();
    }
    void write(Thread &thread)
    {
        if (!thread.waiting)
            return;
        rxt::LaneWriter &writer = thread.source->writer();
        writer.instruction(writer.site(*thread.waiting, rxt::unknown_mode, {}));
        thread.waiting.reset();
    }
    void write_all()
    {
        for (auto &entry : threads_)
            write(entry.second);
    }

    Importer importer_;
    std::map<uint32_t, Thread> threads_;
    // What is mapped now, and the snapshot that is being read.
    std::vector<rxt::MapEvent> maps_;
    std::optional<std::vector<rxt::MapEvent>> snapshot_;
};
} // namespace

bool is_memory_trace(Bytes file)
{
    return file.size >= header_size && !std::memcmp(file.data, magic, sizeof magic - 1);
}

ImportReport import_memory_trace(Bytes file, const Properties &properties, const Sink &sink,
                                 Progress *progress)
{
    if (!is_memory_trace(file))
        fail_invalid("not a memory trace");
    Cursor cursor(file);
    cursor.take(sizeof magic - 1);
    const uint32_t version = cursor.u32();
    if (version != known_version)
        fail_unsupported("memory trace of version " + std::to_string(version));
    if (cursor.u32() != x86)
        fail_unsupported("memory trace of another instruction set");
    rxt::Config config;
    config.architecture.isa = rxt::Isa::x86_64;
    config.profile = rxt::Profile::standard;
    config.capabilities = uint64_t(rxt::Capability::reads) | uint64_t(rxt::Capability::writes);
    MemoryImport import(std::move(config), properties, sink, progress);
    for (uint64_t number = 1; !cursor.empty(); ++number)
    {
        if (!(number & 0xffff))
            import.advance(file.size - cursor.remaining());
        if (cursor.remaining() < record_size)
        {
            import.lose_record("records without an end", number);
            break;
        }
        const Record record = Record::decode(cursor.take(record_size));
        if (record.tag == instruction_tag_code)
            import.instruction(record);
        else if (record.is_access())
            import.access(record, number);
        else if (record.tag == map_tag_code)
        {
            if (cursor.remaining() < record.name)
            {
                import.lose_record("records without an end", number);
                break;
            }
            import.map(record, cursor.take(record.name).text(), number);
        }
        else if (record.tag == snapshot_tag_code)
            import.snapshot();
        else
        {
            // A length could be hidden in it, so nothing after it is certain.
            import.lose_record("records of an unknown kind, which end the import", number);
            break;
        }
    }
    import.advance(file.size);
    return import.finish();
}
} // namespace chernobog::trace::importing
