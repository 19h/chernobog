#include "memory_search.hpp"
#include <algorithm>

namespace chernobog::trace
{
MemorySearch::MemorySearch(const Store &store, uint64_t event, Moment moment,
                           const MemoryWalk::Range &range, Progress *progress)
    : store_(store), event_(event), walk_(store, event, moment, range, progress),
      bytes_(walk_.size()), open_((bytes_.size() + 63) / 64)
{
    find_open();
}

MemoryState MemorySearch::run()
{
    search_event();
    search_back();
    search_ahead();
    return describe();
}

void MemorySearch::find_open()
{
    std::fill(open_.begin(), open_.end(), 0);
    for (size_t at = 0; at < bytes_.size(); ++at)
        open_[at / 64] |= uint64_t(bytes_[at].status == Status::open) << (at % 64);
}

bool MemorySearch::has_open(size_t first, size_t last) const
{
    for (size_t word = first / 64; word <= last / 64; ++word)
    {
        uint64_t wanted = ~uint64_t(0);
        if (word == first / 64)
            wanted &= ~uint64_t(0) << (first % 64);
        if (word == last / 64)
            wanted &= ~uint64_t(0) >> (63 - last % 64);
        if (open_[word] & wanted)
            return true;
    }
    return false;
}

void MemorySearch::fill(Scan &scan, const Touch &touch, size_t begin, size_t end,
                        const uint8_t *bytes) const
{
    // Without contents, a look tells nothing.
    if (touch.is_look() && !bytes)
        return;
    Found found;
    found.status = bytes ? Status::known : Status::lost;
    found.absence = touch.kind == Touch::Kind::gap ? Absence::left_out : Absence::changed;
    found.evidence = touch.kind == Touch::Kind::read       ? Evidence::read
                     : touch.kind == Touch::Kind::write    ? Evidence::write
                     : touch.kind == Touch::Kind::contents ? Evidence::contents
                                                           : Evidence::change;
    found.event = walk_.event_at(scan.plan.segment, touch.time).value_or(Query::no_event);
    if (scan.is_ahead)
    {
        if (!touch.is_look())
            found.status = Status::lost;
        else if (touch.kind == Touch::Kind::contents)
            found.evidence = Evidence::later_contents;
        else if (found.event != event_)
            found.evidence = Evidence::later_read;
    }
    for (size_t at = begin; at < end; ++at)
    {
        Found &byte = scan.bytes[at];
        if (byte.status == Status::done || (scan.is_ahead && byte.status != Status::open))
            continue;
        scan.open -= byte.status == Status::open;
        byte = found;
        if (found.status == Status::known)
            byte.value = bytes[at - begin];
    }
}

void MemorySearch::run_scan(Scan &scan) const
{
    scan.bytes.resize(bytes_.size());
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (bytes_[at].status != Status::open)
            scan.bytes[at].status = Status::done;
        else
            ++scan.open;
    walk_.run(scan.plan, scan.begin, scan.end,
              [&](const Touch &touch, const View *, size_t begin, size_t end, const uint8_t *bytes)
              {
                  fill(scan, touch, begin, end, bytes);
                  return !scan.is_ahead || scan.open;
              });
}

std::optional<MemorySearch::Scan> MemorySearch::plan(uint32_t chunk) const
{
    const std::optional<MemoryWalk::Plan> plan =
        walk_.plan(chunk, [&](size_t first, size_t last) { return has_open(first, last); });
    if (!plan)
        return std::nullopt;
    Scan scan;
    scan.plan = *plan;
    return scan;
}

void MemorySearch::merge(const Scan &scan)
{
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (bytes_[at].status == Status::open && scan.bytes[at].status != Status::open)
            bytes_[at] = scan.bytes[at];
}

void MemorySearch::run_scans(std::vector<Scan> &scans)
{
    uint64_t instructions = 0;
    for (const Scan &scan : scans)
        if (scan.plan.has_accesses)
            instructions += store_.segments()[scan.plan.segment].instructions;
    run_batch(scans.size(), instructions, [&](size_t number) { run_scan(scans[number]); });
    for (const Scan &scan : scans)
        merge(scan);
    find_open();
    scans.clear();
}

void MemorySearch::search_event()
{
    // After the event, its own accesses are the last ones in any case.
    const bool is_before = walk_.time() % 2 != 0;
    if (!is_before || (walk_.has_changes() && !walk_.is_any_shared()))
        return;
    std::optional<Scan> scan = plan(walk_.chunk());
    if (!scan)
        return;
    scan->is_ahead = true;
    scan->begin = walk_.time();
    scan->end = walk_.time() + 1;
    run_scan(*scan);
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (scan->bytes[at].status == Status::known)
            bytes_[at] = scan->bytes[at];
    find_open();
}

void MemorySearch::search_back()
{
    std::vector<Scan> scans;
    if (std::optional<Scan> scan = plan(walk_.chunk()))
    {
        scan->end = walk_.time();
        scans.push_back(std::move(*scan));
        run_scans(scans);
    }
    size_t batch = 1;
    for (uint32_t chunk = walk_.chunk(); chunk-- > 0 && has_open();)
    {
        if (std::optional<Scan> scan = plan(chunk))
            scans.push_back(std::move(*scan));
        if (scans.size() < batch && chunk)
            continue;
        run_scans(scans);
        batch = std::min(2 * batch, largest_batch);
    }
    run_scans(scans);
}

void MemorySearch::search_ahead()
{
    std::vector<Found> found = bytes_;
    for (Found &byte : bytes_)
        byte.status = byte.status == Status::known ? Status::done : Status::open;
    find_open();
    if (!has_open())
    {
        bytes_ = std::move(found);
        return;
    }
    const std::vector<uint32_t> &segments = store_.lane(walk_.lane()).segments;
    std::vector<Scan> scans;
    size_t batch = 1;
    for (uint32_t chunk = walk_.chunk(); chunk < segments.size() && has_open(); ++chunk)
    {
        if (std::optional<Scan> scan = plan(chunk))
        {
            scan->is_ahead = true;
            scan->begin = chunk == walk_.chunk() ? walk_.time() : 0;
            scans.push_back(std::move(*scan));
        }
        if (scans.size() < batch && chunk + 1 < segments.size())
            continue;
        run_scans(scans);
        batch = std::min(2 * batch, largest_batch);
    }
    for (size_t at = 0; at < found.size(); ++at)
        if (bytes_[at].status == Status::known)
            found[at] = bytes_[at];
    bytes_ = std::move(found);
}

MemoryState MemorySearch::describe() const
{
    MemoryState state;
    if (!walk_.is_machine())
        state.mapping = walk_.find_mapping(walk_.parts().front().address);
    // Joins it with the last part when the same is known about both. `next` has
    // no contents, but there is a `value` when its byte is known.
    const auto add = [&](const MemoryPart &next, std::optional<uint8_t> value)
    {
        const auto continues = [&](const MemoryPart &last)
        {
            const std::optional<uint64_t> physical =
                last.physical ? std::optional<uint64_t>(*last.physical + last.size) : std::nullopt;
            return value.has_value() == !last.bytes.empty() && next.event == last.event &&
                   next.is_certain == last.is_certain && next.physical == physical &&
                   (value ? next.evidence == last.evidence : next.absence == last.absence);
        };
        if (!state.parts.empty() && continues(state.parts.back()))
            state.parts.back().size += next.size;
        else
            state.parts.push_back(next);
        if (value)
            state.parts.back().bytes.push_back(*value);
    };
    bool is_page_shared = false;
    for (const MemoryWalk::Part &part : walk_.parts())
    {
        if (!part.first)
        {
            MemoryPart next;
            next.address = part.address;
            next.size = part.size;
            next.physical = part.physical;
            next.absence = part.absence;
            add(next, std::nullopt);
            continue;
        }
        for (size_t at = 0; at < part.size; ++at)
        {
            const Found &byte = bytes_[*part.first + at];
            MemoryPart next;
            next.address = part.address + at;
            next.size = 1;
            if (part.physical)
                next.physical = *part.physical + at;
            if (!walk_.is_machine() && (!at || next.address % rxt::page_size == 0))
                is_page_shared = walk_.has_changes() && walk_.is_shared(next.address);
            if (byte.event != Query::no_event)
                next.event = byte.event;
            next.evidence = byte.evidence;
            next.absence = byte.absence;
            const bool is_known = byte.status == Status::known;
            const bool is_access =
                byte.evidence == Evidence::read || byte.evidence == Evidence::write;
            const bool is_own = next.event == event_ && is_access;
            next.is_certain = is_known && (is_own || (walk_.has_changes() && !is_page_shared));
            add(next, is_known ? std::optional<uint8_t>(byte.value) : std::nullopt);
        }
    }
    return state;
}
} // namespace chernobog::trace
