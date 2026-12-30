#include "transcript.hpp"
#include "contents.hpp"
#include "replay.hpp"

namespace chernobog::trace::rxt
{
namespace
{
// Instructions between two samples of the registers.
constexpr uint32_t sample_distance = 64;

class Transcript
{
  public:
    Digest finish()
    {
        flush();
        return digest_.finish();
    }

    void head(const Recording &recording)
    {
        const Config &config = recording.config();
        const Architecture &architecture = config.architecture;
        tag('H');
        number(uint8_t(architecture.isa));
        optional(architecture.flags);
        number(architecture.registers.size());
        for (const Register &entry : architecture.registers)
        {
            text(entry.name);
            number(uint8_t(entry.kind));
            number(entry.cell);
            number(entry.bits);
        }
        number(uint8_t(config.profile));
        number(config.capabilities);
        number(config.chunk_instructions);
        number(config.properties.size());
        for (const auto &property : config.properties)
        {
            text(property.first);
            text(property.second);
        }
        const Directory &directory = recording.directory();
        number(directory.finished);
        number(directory.pages.size());
        number(directory.end);
        raw({directory.identity.data(), directory.identity.size()});
    }

    void lane(const Recording &recording, const Lane &lane, const Forms &forms)
    {
        tag('L');
        number(lane.id);
        text(lane.name);
        number(lane.origin.has_value());
        if (lane.origin)
        {
            number(lane.origin->lane);
            number(lane.origin->instruction);
            number(lane.origin->forms);
        }
        number(forms.size());
        for (const Form &entry : forms)
            form(entry);
        for (size_t number = 0; number < lane.chunks.size(); ++number)
            chunk(recording.chunk(lane, number), forms, recording.config().architecture);
        walk_contents(recording, lane,
                      [this](uint64_t offset, Bytes block)
                      {
                          tag('M');
                          number(offset);
                          data(block);
                      });
        const std::vector<Index> groups = recording.index(lane);
        for (size_t group = 0; group < groups.size(); ++group)
            index(groups[group], recording.used_bytes(lane, group, groups[group]));
        tag('Z');
        number(lane.end.has_value());
        if (lane.end)
        {
            number(uint8_t(lane.end->reason));
            number(lane.end->instructions);
            number(lane.end->forms);
            number(lane.end->chunks);
            optional(lane.end->omitted);
            text(lane.end->detail);
        }
    }

  private:
    void flush()
    {
        digest_.update({bytes_.data(), bytes_.size()});
        bytes_.clear();
    }
    void tag(char tag)
    {
        if (bytes_.size() >= size_t(1) << 16)
            flush();
        bytes_.push_back(uint8_t(tag));
    }
    void number(uint64_t value)
    {
        for (; value > 0x7f; value >>= 7)
            bytes_.push_back(uint8_t(value | 0x80));
        bytes_.push_back(uint8_t(value));
    }
    void word(uint64_t value)
    {
        bytes_.resize(bytes_.size() + 8);
        store_little64(bytes_.data() + bytes_.size() - 8, value);
    }
    void raw(Bytes bytes) { bytes_.insert(bytes_.end(), bytes.begin(), bytes.end()); }
    void data(Bytes bytes)
    {
        number(bytes.size);
        raw(bytes);
    }
    void text(const std::string &text) { data({text.data(), text.size()}); }
    template <typename Number> void optional(const std::optional<Number> &value)
    {
        number(value.has_value());
        if (value)
            number(*value);
    }

    void form(const Form &form)
    {
        tag('F');
        number(form.address);
        number(form.mode);
        number(uint8_t(form.flow));
        data({form.bytes.data(), form.bytes.size()});
        number(form.accesses.size());
        for (const AccessShape &access : form.accesses)
        {
            number(access.write);
            number(access.size);
        }
        number(form.cells.size());
        for (const uint16_t cell : form.cells)
            number(cell);
    }

    void chunk(const Chunk &chunk, const Forms &forms, const Architecture &architecture)
    {
        tag('C');
        number(chunk.base());
        number(chunk.instructions());
        number(chunk.epoch());
        number(chunk.window());
        number(chunk.barrier());
        Replay replay(chunk, forms, architecture);
        const std::vector<Event> &events = chunk.events();
        size_t next = 0;
        std::vector<uint64_t> probes;
        for (;;)
        {
            const uint32_t position = replay.position();
            for (; next < events.size() && events[next].position == position; ++next)
                event(events[next]);
            replay.prepare();
            if (position % sample_distance == 0 || position == chunk.instructions())
            {
                tag('R');
                number(replay.context());
                number(replay.window());
                for (size_t cell = 0; cell < architecture.cells; ++cell)
                {
                    const std::optional<uint64_t> value = replay.cell(cell);
                    number(value.has_value());
                    if (value)
                        word(*value);
                }
            }
            Replay::Step step;
            if (!replay.step(step))
                break;
            const uint32_t number_of_form = chunk.forms()[step.local_form];
            tag('I');
            number(number_of_form);
            for (size_t index = 0; index < step.count; ++index)
                word(step.values[index]);
            // The byte at the address of each access, and the one after it.
            size_t at = 0;
            for (const AccessShape &access : forms[number_of_form].accesses)
            {
                const uint64_t address = step.values[at];
                optional(replay.memory(address));
                optional(replay.memory(address + access.size));
                at += 1 + access.units();
            }
        }
        replay.finish();
        const std::vector<MemoryPage> pages = chunk.memory_pages();
        tag('P');
        number(pages.size());
        for (const MemoryPage &page : pages)
        {
            number(page.number);
            number(page.uses);
        }
    }

    void event(const Event &event)
    {
        tag('E');
        number(uint16_t(event.code));
        switch (event.code)
        {
        case EventCode::registers:
        {
            size_t changes = 0;
            event.each_register([&](uint16_t, uint64_t) { ++changes; });
            number(changes);
            event.each_register(
                [&](uint16_t cell, uint64_t value)
                {
                    number(cell);
                    word(value);
                });
            break;
        }
        case EventCode::memory:
        case EventCode::transfer_read:
        case EventCode::transfer_write:
            number(event.value);
            data(event.bytes);
            break;
        case EventCode::memory_unknown:
        case EventCode::transfer_known:
        case EventCode::transfer_unknown_read:
        case EventCode::transfer_unknown_write:
            number(event.value);
            number(event.length);
            break;
        case EventCode::context_switch:
        case EventCode::window:
        case EventCode::outcome:
            number(event.value);
            break;
        case EventCode::gap:
            optional(event.counted ? std::optional<uint64_t>(event.value) : std::nullopt);
            break;
        default:
            data(event.bytes);
            break;
        }
    }

    void index(const Index &index, const UsedBytes &used)
    {
        tag('X');
        number(index.first);
        number(index.chunks.size());
        for (const Index::ChunkEntry &entry : index.chunks)
        {
            number(entry.instructions);
            number(entry.epoch);
            number(entry.window);
            number(entry.barrier);
        }
        number(index.forms.size());
        for (const Index::FormEntry &entry : index.forms)
        {
            number(entry.form);
            number(entry.executions);
            set(entry.chunks);
        }
        number(index.pages.size());
        for (size_t page = 0; page < index.pages.size(); ++page)
        {
            const Index::PageEntry &entry = index.pages[page];
            number(entry.number);
            set(entry.reads);
            set(entry.changes);
            const ChunkSet chunks = entry.reads | entry.changes;
            for (std::optional<size_t> chunk = chunks.next(0); chunk;
                 chunk = chunks.next(*chunk + 1))
            {
                const SpanLists::List spans = used.get(page, *chunk);
                number(spans.size());
                for (const ByteSpan &span : spans)
                {
                    number(span.begin);
                    number(span.end);
                }
            }
        }
        number(index.contexts.size());
        for (const Index::ContextEntry &entry : index.contexts)
        {
            number(entry.context);
            set(entry.chunks);
        }
    }

    void set(const ChunkSet &chunks)
    {
        number(chunks.size());
        for (std::optional<size_t> chunk = chunks.next(0); chunk; chunk = chunks.next(*chunk + 1))
            number(*chunk);
    }

    std::vector<uint8_t> bytes_;
    Sha256 digest_;
};
} // namespace

Digest transcript_digest(const Recording &recording)
{
    Transcript transcript;
    transcript.head(recording);
    const AllForms forms = recording.forms();
    for (size_t lane = 0; lane < recording.lanes().size(); ++lane)
        transcript.lane(recording, recording.lanes()[lane], forms.lane(lane));
    return transcript.finish();
}
} // namespace chernobog::trace::rxt
