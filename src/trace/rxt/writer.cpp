#include "writer.hpp"
#include "container.hpp"
#include "flow.hpp"
#include <algorithm>

namespace chernobog::trace::rxt
{
namespace
{
constexpr uint32_t no_form = 0xffffffff;
// Instructions with more accesses report them as events.
constexpr size_t max_accesses = 8;
// A chunk ends early when it needs about this much memory.
constexpr size_t max_weight = size_t(64) << 20;
// Longer ranges make the chunk a barrier instead of listing their pages.
constexpr uint64_t max_unknown_pages = 256;

uint64_t low_bytes(uint64_t value, unsigned size)
{
    return value & (~uint64_t(0) >> (64 - 8 * size));
}

// Appends the values in the smallest width that holds them all.
void put_plain(const std::vector<uint64_t> &values, Output &out)
{
    uint64_t all = 0;
    for (const uint64_t value : values)
        all |= value;
    size_t width = 1;
    while (width < 8 && all >> (8 * width))
        ++width;
    out.u8(uint8_t(width));
    for (const uint64_t value : values)
        out.sized(value, width);
}

void put_registers(const Registers &registers, Output &out)
{
    const size_t cells = registers.cells.size();
    for (size_t first = 0; first < cells; first += 8)
    {
        uint8_t known = 0;
        for (size_t cell = first; cell < std::min(first + 8, cells); ++cell)
            known = uint8_t(known | registers.known[cell] << (cell - first));
        out.u8(known);
    }
    for (size_t cell = 0; cell < cells; ++cell)
        if (registers.known[cell])
            out.u64(registers.cells[cell]);
}
} // namespace

RecordingWriter::RecordingWriter(Sink sink, const Config &config)
    : sink_(std::move(sink)), config_(config)
{
    const std::vector<uint8_t> header = encode_file_header();
    sink_({header.data(), header.size()});
    end_ = header.size();
    append(config_.encode());
}

std::vector<uint8_t> RecordingWriter::append(const PageBuilder &page)
{
    std::vector<uint8_t> bytes = page.seal();
    const PageHeader header = PageHeader::decode({bytes.data(), bytes.size()});
    identity_.update({header.digest.data(), header.digest.size()});
    kinds_.u8(uint8_t(page.kind()));
    page_lanes_.varint(page.lane());
    lengths_.varint(bytes.size());
    bases_.varint(page.base());
    end_ += bytes.size();
    ++pages_;
    sink_({bytes.data(), bytes.size()});
    return bytes;
}

void RecordingWriter::finish()
{
    PageBuilder page(PageKind::directory, 0, pages_);
    page.stream(directory_stream::kinds, std::move(kinds_));
    page.stream(directory_stream::lanes, std::move(page_lanes_));
    page.stream(directory_stream::lengths, std::move(lengths_));
    page.stream(directory_stream::bases, std::move(bases_));
    const Digest digest = identity_.finish();
    Output identity;
    identity.raw({digest.data(), digest.size()});
    page.stream(directory_stream::identity, std::move(identity));
    const std::vector<uint8_t> bytes = page.seal();
    sink_({bytes.data(), bytes.size()});
    Output footer;
    footer.u64(end_);
    footer.u64(bytes.size());
    footer.u64(0);
    footer.raw({footer_magic, sizeof footer_magic});
    sink_(footer.view());
}

LaneWriter::LaneWriter(RecordingWriter &file, const std::string &name, uint64_t context,
                       const std::optional<Origin> &origin)
    : file_(file), lane_(file.add_lane()), context_(context),
      classes_(file.config().architecture.classes()), registers_(file.config().architecture.cells),
      contexts_{{context, registers_}}
{
    PageBuilder page(PageKind::lane, lane_, 0);
    Output fields, text;
    if (origin)
        for (const uint64_t field : {uint64_t(origin->lane), origin->instruction, uint64_t(0)})
            fields.varint(field);
    page.stream(lane_stream::fields, std::move(fields));
    text.raw({name.data(), name.size()});
    page.stream(lane_stream::text, std::move(text));
    file_.append(page);
}

uint32_t LaneWriter::site(uint64_t address, uint8_t mode, Bytes bytes)
{
    const auto matches = [&](const Site &site)
    {
        return site.mode == mode && site.bytes.size() == bytes.size &&
               std::equal(bytes.begin(), bytes.end(), site.bytes.begin());
    };
    const auto [latest, is_new] = latest_.try_emplace(address, uint32_t(sites_.size()));
    if (!is_new && matches(sites_[latest->second]))
        return latest->second;
    Output key;
    key.u64(address);
    key.u8(mode);
    key.raw(bytes);
    const auto [entry, added] =
        site_numbers_.try_emplace(key.view().text(), uint32_t(sites_.size()));
    if (added)
    {
        sites_.push_back({address, mode, {bytes.begin(), bytes.end()}});
        plain_forms_.push_back(no_form);
    }
    latest->second = entry->second;
    return entry->second;
}

void LaneWriter::add_event(EventCode code, Output payload)
{
    weight_ += sizeof(PendingEvent) + payload.size();
    events_.push_back({uint32_t(path_.size()), code, std::move(payload)});
}

void LaneWriter::memory(uint64_t address, Bytes bytes)
{
    if (address + bytes.size < address)
        fail_invalid("size of a memory access");
    shadow_.write(address, bytes);
    use_pages(address, bytes.size, MemoryPage::changed);
    Output payload;
    payload.varint(address);
    payload.raw(bytes);
    add_event(EventCode::memory, std::move(payload));
    if (weight_ >= max_weight)
        flush();
}

void LaneWriter::memory_unknown(uint64_t address, uint64_t length)
{
    if (address + length < address)
        fail_invalid("size of a memory access");
    shadow_.forget(address, length);
    use_unknown_pages(address, length, MemoryPage::changed);
    Output payload;
    payload.varint(address);
    payload.varint(length);
    add_event(EventCode::memory_unknown, std::move(payload));
}

void LaneWriter::gap(std::optional<uint64_t> instructions)
{
    shadow_.clear();
    barrier_ = true;
    Output payload;
    if (instructions)
        payload.varint(*instructions);
    add_event(EventCode::gap, std::move(payload));
}

void LaneWriter::switch_to(uint64_t context)
{
    waiting_.insert_or_assign(context_, std::move(registers_));
    context_ = context;
    registers_ = waiting_.try_emplace(context, file_.config().architecture.cells).first->second;
    if (std::none_of(contexts_.begin(), contexts_.end(),
                     [&](const auto &entry) { return entry.first == context; }))
        contexts_.emplace_back(context, registers_);
    Output payload;
    payload.varint(context);
    add_event(EventCode::context_switch, std::move(payload));
}

void LaneWriter::forget_registers()
{
    if (std::find(registers_.known.begin(), registers_.known.end(), 1) == registers_.known.end())
        return;
    // Only the start of a chunk says that a register is not known.
    flush();
    registers_ = Registers(registers_.cells.size());
    contexts_ = {{context_, registers_}};
}

void LaneWriter::access(bool write, uint64_t address, unsigned size, uint64_t value)
{
    if (!size || size > 8 || address + size < address)
        fail_invalid("size of a memory access");
    accesses_.push_back({address, size, low_bytes(value, size), write, true});
}

void LaneWriter::unknown_access(bool write, uint64_t address, uint64_t length)
{
    if (address + length < address)
        fail_invalid("size of a memory access");
    accesses_.push_back({address, length, 0, write, false});
}

void LaneWriter::change(uint16_t cell, uint64_t value)
{
    for (Change &change : changes_)
        if (change.cell == cell)
        {
            change.value = value;
            return;
        }
    changes_.push_back({cell, value});
}

std::string LaneWriter::form_key(uint32_t site) const
{
    std::string key(reinterpret_cast<const char *>(&site), sizeof site);
    for (const Access &access : accesses_)
        key.push_back(char(access.length | (access.write ? 0x80 : 0)));
    // No access has this size.
    key.push_back(0);
    for (const Change &change : changes_)
        key.append(reinterpret_cast<const char *>(&change.cell), sizeof change.cell);
    return key;
}

uint32_t LaneWriter::find_form(uint32_t site)
{
    uint32_t &number = accesses_.empty() && changes_.empty()
                           ? plain_forms_[site]
                           : form_numbers_.try_emplace(form_key(site), no_form).first->second;
    if (number != no_form)
        return number;
    number = uint32_t(forms_.size());
    NewForm form;
    form.address = sites_[site].address;
    form.mode = sites_[site].mode;
    form.bytes = sites_[site].bytes;
    form.flow = classify(file_.config().architecture.isa, form.mode,
                         {form.bytes.data(), form.bytes.size()});
    for (const Access &access : accesses_)
        form.accesses.push_back({access.write, uint8_t(access.length)});
    for (const Change &change : changes_)
        form.cells.push_back(change.cell);
    // A read usually finds what the last access to its address has shown.
    form.each_slot(
        [&](const Slot &slot)
        {
            Rule rule;
            if (slot.kind == SlotKind::data && !form.accesses[slot.access].write)
                rule.op = Op::memory;
            form.rules.push_back(rule);
        });
    Use use;
    use.slots.resize(form.rules.size());
    uses_.push_back(std::move(use));
    forms_.push_back(std::move(form));
    return number;
}

void LaneWriter::transfer_accesses()
{
    for (const Access &access : accesses_)
    {
        const uint8_t uses = access.write ? MemoryPage::changed : MemoryPage::read;
        Output payload;
        payload.varint(access.address);
        if (access.known)
        {
            payload.sized(access.value, size_t(access.length));
            shadow_.store(access.address, unsigned(access.length), access.value);
            use_pages(access.address, access.length, uses);
        }
        else
        {
            payload.varint(access.length);
            if (access.write)
                shadow_.forget(access.address, access.length);
            use_unknown_pages(access.address, access.length, uses);
        }
        const EventCode known = access.write ? EventCode::transfer_write : EventCode::transfer_read;
        const EventCode unknown =
            access.write ? EventCode::transfer_unknown_write : EventCode::transfer_unknown_read;
        add_event(access.known ? known : unknown, std::move(payload));
    }
    accesses_.clear();
}

void LaneWriter::use_pages(uint64_t address, uint64_t length, uint8_t uses)
{
    if (!length)
        return;
    const uint64_t last_address = address + length - 1;
    const uint64_t first = address >> page_bits, last = last_address >> page_bits;
    for (uint64_t number = first; number <= last; ++number)
    {
        PageUse &page = pages_[number];
        page.uses |= uses;
        mark(page.bytes, number == first ? address % page_size : 0,
             number == last ? last_address % page_size + 1 : page_size);
    }
}

void LaneWriter::use_unknown_pages(uint64_t address, uint64_t length, uint8_t uses)
{
    if (length >> page_bits >= max_unknown_pages)
        barrier_ = true;
    else
        use_pages(address, length, uses);
}

void LaneWriter::instruction(uint32_t site)
{
    // Events come before the accesses of a form. To keep the order, all are one
    // or the other.
    if (accesses_.size() > max_accesses ||
        std::any_of(accesses_.begin(), accesses_.end(),
                    [](const Access &access) { return !access.known; }))
        transfer_accesses();
    const uint32_t number = find_form(site);
    Use &use = uses_[number];
    const uint32_t execution = use.executions++;
    size_t slot = 0;
    const auto store = [&](uint64_t value)
    {
        use.slots[slot].values.push_back(value);
        weight_ += sizeof value;
    };
    for (const Access &access : accesses_)
    {
        const unsigned size = unsigned(access.length);
        store(access.address);
        ++slot;
        uint64_t known = 0;
        const bool is_known = !access.write && shadow_.load(access.address, size, known);
        if (is_known && known != access.value)
            use.slots[slot].misses.push_back(execution);
        if (!is_known || known != access.value)
            store(access.value);
        ++slot;
        shadow_.store(access.address, size, access.value);
        use_pages(access.address, size, access.write ? MemoryPage::changed : MemoryPage::read);
    }
    for (const Change &change : changes_)
    {
        store(change.value);
        ++slot;
        registers_.set(change.cell, change.value);
    }
    accesses_.clear();
    changes_.clear();
    path_.push_back(number);
    if (path_.size() >= file_.config().chunk_instructions || weight_ >= max_weight)
        flush();
}

std::unordered_map<uint32_t, uint32_t> LaneWriter::put_path(PageBuilder &page) const
{
    std::vector<uint32_t> forms;
    for (uint32_t form = 0; form < uses_.size(); ++form)
        if (uses_[form].executions)
            forms.push_back(form);
    std::unordered_map<uint32_t, uint32_t> local;
    Output numbers;
    numbers.varint(forms.size());
    uint32_t next = 0;
    for (const uint32_t form : forms)
    {
        local.emplace(form, uint32_t(local.size()));
        numbers.varint(form - next);
        next = form + 1;
    }
    page.stream(chunk_stream::forms, std::move(numbers));

    // The followers of each local form in the order in which they occur.
    std::vector<std::vector<uint32_t>> followers(forms.size());
    std::unordered_map<uint64_t, uint32_t> choices;
    std::vector<uint32_t> steps, taken;
    steps.reserve(path_.size());
    taken.reserve(path_.size());
    for (const uint32_t form : path_)
        steps.push_back(local.at(form));
    for (size_t index = 1; index < steps.size(); ++index)
    {
        std::vector<uint32_t> &known = followers[steps[index - 1]];
        const uint32_t to = steps[index];
        // Most forms have one follower, and most others repeat the first.
        if (!known.empty() && known.front() == to)
        {
            taken.push_back(0);
            continue;
        }
        const uint64_t edge = uint64_t(steps[index - 1]) << 32 | to;
        const auto [entry, is_new] = choices.try_emplace(edge, uint32_t(known.size()));
        if (is_new)
            known.push_back(to);
        taken.push_back(entry->second);
    }
    Output edges, selections;
    for (size_t from = 0; from < followers.size(); ++from)
    {
        const std::vector<uint32_t> &known = followers[from];
        const bool is_next = known.size() == 1 && known.front() == from + 1;
        edges.varint(is_next ? 0 : known.size());
        if (!is_next)
            for (const uint32_t to : known)
                edges.signed_varint(int64_t(to) - int64_t(from));
    }
    for (size_t index = 0; index < taken.size(); ++index)
    {
        if (followers[steps[index]].size() < 2)
            continue;
        selections.u8(uint8_t(std::min<uint32_t>(taken[index], 0xff)));
        if (taken[index] >= 0xff)
            selections.varint(taken[index] - 0xff);
    }
    page.stream(chunk_stream::followers, std::move(edges));
    page.stream(chunk_stream::choices, std::move(selections));
    return local;
}

void LaneWriter::put_events(PageBuilder &page)
{
    Output positions, codes, payloads;
    uint32_t previous = 0;
    for (const PendingEvent &event : events_)
    {
        positions.varint(event.position - previous);
        previous = event.position;
        codes.varint(uint16_t(event.code));
        codes.varint(event.payload.size());
        payloads.raw(event.payload.view());
    }
    page.stream(chunk_stream::event_positions, std::move(positions));
    page.stream(chunk_stream::event_codes, std::move(codes));
    page.stream(chunk_stream::event_data, std::move(payloads));
}

void LaneWriter::put_values(PageBuilder &page, const std::vector<uint32_t> &local_forms)
{
    Output columns, failures, values[chunk_stream::value_streams];
    uint64_t index = 0, next = 0;
    const auto put = [&](const StoredValues &stored, size_t kind, bool has_rule)
    {
        const size_t start = values[kind].size();
        put_plain(stored.values, values[kind]);
        columns.varint(index - next);
        next = index + 1;
        columns.u8(0);
        columns.varint(stored.values.size());
        columns.varint(values[kind].size() - start);
        if (has_rule)
            columns.varint(stored.misses.size());
        uint32_t expected = 0;
        for (const uint32_t miss : stored.misses)
        {
            failures.varint(miss - expected);
            expected = miss + 1;
        }
    };
    for (const uint32_t number : local_forms)
    {
        const NewForm &form = forms_[number];
        size_t at = 0;
        form.each_slot(
            [&](const Slot &slot)
            {
                size_t kind = 0;
                if (slot.kind == SlotKind::data)
                    kind = form.accesses[slot.access].write ? 2 : 1;
                else if (slot.kind == SlotKind::cell)
                    kind = 3 + size_t(classes_[slot.cell]);
                if (const StoredValues &stored = uses_[number].slots[at]; !stored.values.empty())
                    put(stored, kind, form.rules[at].op != Op::stored);
                ++at;
                ++index;
            });
    }
    page.stream(chunk_stream::columns, std::move(columns));
    page.stream(chunk_stream::failures, std::move(failures));
    for (size_t kind = 0; kind < chunk_stream::value_streams; ++kind)
        page.stream(uint16_t(chunk_stream::values + kind), std::move(values[kind]));
}

void LaneWriter::put_pages(PageBuilder &page) const
{
    Output pages;
    uint64_t next = 0;
    for (const auto &[number, use] : pages_)
    {
        pages.varint((number - next) << 2 | use.uses);
        next = number + 1;
    }
    page.stream(chunk_stream::memory_pages, std::move(pages));
}

void LaneWriter::flush()
{
    if (path_.empty() && events_.empty())
        return;
    if (written_forms_ < forms_.size())
        file_.append(encode_forms(lane_, forms_, written_forms_));
    written_forms_ = forms_.size();

    PageBuilder page(PageKind::chunk, lane_, base_);
    const std::unordered_map<uint32_t, uint32_t> local = put_path(page);
    std::vector<uint32_t> local_forms(local.size());
    for (const auto &[form, number] : local)
        local_forms[number] = form;
    Output meta;
    meta.varint(path_.size());
    meta.varint(path_.empty() ? 0 : local.at(path_.front()));
    // The epoch stays the same, because the source of the lanes does not order
    // them. Window, contexts, events and barrier follow.
    meta.varint(0);
    meta.varint(0);
    meta.varint(contexts_.size());
    meta.varint(events_.size());
    meta.varint(barrier_);
    page.stream(chunk_stream::meta, std::move(meta));
    Output contexts;
    for (const auto &[context, registers] : contexts_)
    {
        contexts.varint(context);
        put_registers(registers, contexts);
    }
    page.stream(chunk_stream::contexts, std::move(contexts));
    put_events(page);
    put_values(page, local_forms);
    put_pages(page);
    const std::vector<uint8_t> bytes = file_.append(page);
    ChunkFacts facts = ChunkFacts::read(
        Chunk::parse(Page::parse({bytes.data(), bytes.size()}), file_.config().architecture));
    for (const auto &entry : pages_)
        facts.spans.push_back(list_spans(entry.second.bytes));
    index_.add(facts);
    ++chunks_;
    if (index_.size() == index_group)
        file_.append(index_.finish().encode(lane_));
    start_chunk();
}

void LaneWriter::start_chunk()
{
    base_ += path_.size();
    path_.clear();
    for (Use &use : uses_)
    {
        if (!use.executions)
            continue;
        use.executions = 0;
        for (StoredValues &slot : use.slots)
        {
            slot.values.clear();
            slot.misses.clear();
        }
    }
    events_.clear();
    pages_.clear();
    barrier_ = false;
    weight_ = 0;
    shadow_.clear();
    contexts_ = {{context_, registers_}};
}

void LaneWriter::finish(EndReason reason, const std::string &detail,
                        const std::optional<uint64_t> &omitted)
{
    if (!accesses_.empty() || !changes_.empty())
        fail_invalid("effects without an instruction");
    flush();
    if (index_.size())
        file_.append(index_.finish().encode(lane_));
    PageBuilder page(PageKind::lane_end, lane_, base_);
    Output fields, text;
    fields.u8(uint8_t(reason));
    fields.varint(forms_.size());
    fields.varint(chunks_);
    if (omitted)
        fields.varint(*omitted);
    text.raw({detail.data(), detail.size()});
    page.stream(lane_stream::fields, std::move(fields));
    page.stream(lane_stream::text, std::move(text));
    file_.append(page);
}
} // namespace chernobog::trace::rxt
