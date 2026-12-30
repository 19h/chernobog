#include "memory_walk.hpp"
#include "accesses.hpp"
#include "rxt/contents.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// Instructions that are worth more than one thread.
constexpr uint64_t least_shared_work = 200'000;
// Views that are checked one by one.
constexpr size_t few_views = 8;

uint64_t page_of(uint64_t address) { return address >> rxt::page_bits; }
size_t offset_of(uint64_t address) { return size_t(address % rxt::page_size); }

// Whether two ranges have a common byte. The first one can wrap around.
bool do_meet(uint64_t address, uint64_t size, uint64_t other, uint64_t other_size)
{
    return address - other < other_size || other - address < size;
}

// The bytes of a view that a touch is about, counted from the start of the view.
struct CommonPart
{
    uint64_t begin = 0, end = 0;
};
CommonPart find_common(const MemoryWalk::Touch &touch, const MemoryWalk::View &view)
{
    const uint64_t offset = touch.address - view.address, ahead = view.address - touch.address;
    if (offset < view.size)
        return {offset, touch.size > view.size - offset ? view.size : offset + touch.size};
    if (ahead < touch.size)
        return {0, std::min<uint64_t>(view.size, touch.size - ahead)};
    return {};
}
} // namespace

void run_batch(size_t count, uint64_t instructions, const std::function<void(size_t)> &work)
{
    if (instructions >= least_shared_work)
    {
        for_each_parallel(count, work);
        return;
    }
    for (size_t number = 0; number < count; ++number)
        work(number);
}

// Where the instructions of a chunk see the wanted bytes. This follows the
// events of the chunk.
class MemoryWalk::Views
{
  public:
    Views(const MemoryWalk &walk, size_t segment)
        : walk_(walk), chunk_(walk.store_.segments()[segment].chunk),
          setting_(walk.history_.start(segment))
    {
        if (!walk_.translations_)
            return;
        for (const View &place : walk_.places_)
        {
            lowest_ = std::min(lowest_, offset_of(place.address));
            highest_ = std::max(highest_, offset_of(place.address) + place.size);
        }
    }

    // Takes the event with this number into account.
    void pass(const rxt::Event &event, size_t number)
    {
        const std::optional<uint32_t> space = setting_.space;
        walk_.history_.apply(walk_.lane_, event, setting_);
        events_ = number + 1;
        const bool is_about_pages = uint16_t(event.code) == rxt::system_code::page ||
                                    event.code == rxt::EventCode::window ||
                                    event.code == rxt::EventCode::gap ||
                                    event.code == rxt::EventCode::memory_unknown;
        is_stale_ |= space != setting_.space || (walk_.translations_ && is_about_pages);
    }

    // Whether an event about all memory of the address space is about the wanted
    // one, too.
    bool is_here() const { return walk_.translations_ || setting_.space == walk_.space_; }

    // Calls `visit` for each view that has a byte of the range, until it returns
    // false.
    template <typename Visit> void each(uint64_t address, uint64_t size, Visit visit)
    {
        if (walk_.translations_)
        {
            // Mostly this is enough to know that there is none.
            const size_t offset = offset_of(address);
            if (size <= rxt::page_size - offset && (offset >= highest_ || offset + size <= lowest_))
                return;
        }
        if (is_stale_)
            update();
        const bool wraps = size && size - 1 > ~address;
        if (views_.size() <= few_views || wraps)
        {
            for (const View &view : views_)
                if (do_meet(address, size, view.address, view.size) && !visit(view))
                    return;
            return;
        }
        // No two of them have a common address.
        auto view = std::partition_point(views_.begin(), views_.end(), [&](const View &other)
                                         { return other.address + (other.size - 1) < address; });
        while (view != views_.end() && do_meet(address, size, view->address, view->size) &&
               visit(*view))
            ++view;
    }

  private:
    void update()
    {
        is_stale_ = false;
        views_.clear();
        if (!walk_.translations_)
        {
            if (setting_.space == walk_.space_)
                views_ = walk_.places_;
            return;
        }
        const Translations &translations = *walk_.translations_;
        const std::optional<rxt::Tables> tables = walk_.history_.tables(setting_);
        const Translations::Time now = Translations::time_at(chunk_, events_);
        for (const View &place : walk_.places_)
        {
            const uint64_t frame = page_of(place.address);
            for (const Translations::Use &use : translations.uses(walk_.lane_, frame))
            {
                if (!use.holds_at(now))
                    continue;
                // Other tables can have the page, or others that count first.
                const auto found = translations.find(walk_.lane_, tables, use.number, now);
                if (found && !found->is_device && found->frame == frame)
                    views_.push_back({use.number << rxt::page_bits | offset_of(place.address),
                                      place.size, place.first});
            }
        }
        std::sort(views_.begin(), views_.end(), [](const View &first, const View &second)
                  { return first.address < second.address; });
        // Several kinds of tables can say the same.
        const auto is_same = [](const View &first, const View &second)
        { return first.address == second.address; };
        views_.erase(std::unique(views_.begin(), views_.end(), is_same), views_.end());
    }

    const MemoryWalk &walk_;
    const uint32_t chunk_;
    Setting setting_;
    // How many events have happened.
    size_t events_ = 0;
    bool is_stale_ = true;
    // In ascending order of their addresses.
    std::vector<View> views_;
    // The wanted bytes of all pages of a machine have their offsets in the page
    // from `lowest_` to before `highest_`.
    size_t lowest_ = rxt::page_size, highest_ = 0;
};

MemoryWalk::MemoryWalk(const Store &store, uint64_t event, Moment moment, const Range &range,
                       Progress *progress)
    : store_(store), history_(store_.history(progress)), progress_(progress)
{
    const rxt::Config &config = store_.recording().config();
    if (config.has(rxt::Capability::translations))
        translations_ = &store_.translations(progress);
    has_changes_ = config.has(rxt::Capability::reads) && config.has(rxt::Capability::writes) &&
                   config.has(rxt::Capability::external_writes);
    const size_t segment = store_.segment_of(event);
    const Store::Segment &place = store_.segments()[segment];
    lane_ = place.lane;
    chunk_ = place.chunk;
    const uint32_t position = uint32_t(event - place.first);
    time_ = moment == Moment::before ? time_of(position) : time_before(position + 1);
    const std::shared_ptr<const Section> section = store_.section(segment);
    instruction_ = section->chunk.base() + position;
    Setting setting = history_.start(segment);
    const std::vector<rxt::Event> &events = section->chunk.events();
    size_t passed = 0;
    for (; passed < events.size() && events[passed].position <= position; ++passed)
        history_.apply(lane_, events[passed], setting);
    space_ = setting.space;
    find_parts(range, setting, Translations::time_at(chunk_, passed));
}

void MemoryWalk::find_parts(const Range &range, const Setting &setting, Translations::Time moment)
{
    if (!translations_)
    {
        size_ = size_t(range.size);
        parts_.push_back({range.address, size_, std::nullopt, size_t(0), Absence::unseen});
        places_.push_back({range.address, size_, 0});
        return;
    }
    const std::optional<rxt::Tables> tables = history_.tables(setting);
    for (uint64_t done = 0; done < range.size;)
    {
        Part part;
        part.address = range.address + done;
        part.size =
            size_t(std::min<uint64_t>(range.size - done, rxt::page_size - offset_of(part.address)));
        done += part.size;
        if (range.is_physical)
            part.physical = part.address;
        else if (const auto place =
                     translations_->find(lane_, tables, page_of(part.address), moment))
        {
            part.physical = place->frame << rxt::page_bits | offset_of(part.address);
            if (place->is_device)
                part.absence = Absence::device;
        }
        if (part.physical && part.absence != Absence::device)
            places_.push_back({*part.physical, part.size, 0});
        parts_.push_back(part);
    }
    // Two virtual pages can be the same physical one, but no byte is searched
    // twice.
    std::sort(places_.begin(), places_.end(),
              [](const View &first, const View &second) { return first.address < second.address; });
    size_t count = 0;
    for (const View &place : places_)
    {
        View *last = count ? &places_[count - 1] : nullptr;
        if (last && page_of(last->address) == page_of(place.address) &&
            place.address - last->address <= last->size)
            last->size = std::max(last->size, size_t(place.address - last->address) + place.size);
        else
            places_[count++] = place;
    }
    places_.resize(count);
    for (View &place : places_)
    {
        place.first = size_;
        size_ += place.size;
    }
    for (Part &part : parts_)
    {
        if (!part.physical || part.absence == Absence::device)
            continue;
        const auto place = std::upper_bound(places_.begin(), places_.end(), *part.physical,
                                            [](uint64_t wanted, const View &other)
                                            { return wanted < other.address; }) -
                           1;
        part.first = place->first + size_t(*part.physical - place->address);
    }
}

bool MemoryWalk::does_matter(const View &view, uint64_t page, size_t begin, size_t end,
                             const Matters &matters)
{
    const uint64_t base = page << rxt::page_bits;
    const uint64_t first = std::max(base + begin, view.address);
    const uint64_t last = std::min(base + (end - 1), view.address + (view.size - 1));
    return first <= last && matters(view.first + size_t(first - view.address),
                                    view.first + size_t(last - view.address));
}

std::optional<uint64_t> MemoryWalk::event_at(size_t segment, Time time) const
{
    const Store::Segment &place = store_.segments()[segment];
    const uint32_t position = time / 2;
    if (position < place.instructions)
        return place.first + position;
    const uint64_t base = store_.recording().lanes()[place.lane].chunks[place.chunk].base;
    return store_.event_of(place.lane, base + position);
}

void MemoryWalk::run(const Plan &plan, Time begin, Time end, const Visit &visit) const
{
    Progress::check(progress_);
    const rxt::Chunk chunk = store_.chunk(plan.segment);
    const std::vector<rxt::Event> &events = chunk.events();
    Views views(*this, plan.segment);
    rxt::ContentsReader contents(store_.recording());
    size_t next = 0;
    uint32_t count = 0;
    bool goes_on = true;
    const auto is_in_time = [&](const Touch &touch)
    { return goes_on && touch.time >= begin && touch.time < end; };
    const auto pass_part = [&](const Touch &touch, const View &view)
    {
        const CommonPart part = find_common(touch, view);
        if (part.begin == part.end)
            return true;
        goes_on = visit(
            touch, &view, view.first + size_t(part.begin), view.first + size_t(part.end),
            touch.bytes ? touch.bytes + (view.address + part.begin - touch.address) : nullptr);
        return goes_on;
    };
    // For addresses that the instructions use.
    const auto pass_touch = [&](const Touch &touch)
    {
        if (is_in_time(touch))
            views.each(touch.address, touch.size,
                       [&](const View &view) { return pass_part(touch, view); });
    };
    const auto pass_everywhere = [&](Touch &touch)
    {
        touch.is_everywhere = true;
        if (is_in_time(touch))
            goes_on = visit(touch, nullptr, 0, size_, nullptr);
    };
    // For events that have physical addresses in a machine.
    const auto pass_store = [&](const rxt::Event &event, Touch &touch)
    {
        const auto store = std::get<rxt::StoreEvent>(*rxt::decode_system_event(event));
        touch.is_physical = true;
        touch.address = store.address;
        touch.size = store.length;
        touch.bytes = store.bytes.size ? store.bytes.data : nullptr;
        for (const View &place : places_)
            if (!is_in_time(touch) || !pass_part(touch, place))
                return;
    };
    // The bytes are at a place in the contents of the recording, or are zeros
    // when there is none.
    const auto pass_told =
        [&](const Touch &touch, std::optional<rxt::ContentsPlace> place, const View &view)
    {
        static constexpr uint8_t zeros[rxt::page_size] = {};
        const CommonPart part = find_common(touch, view);
        if (place)
            place->offset += view.address + part.begin - touch.address;
        for (uint64_t at = part.begin; at < part.end;)
        {
            const Bytes bytes = place ? contents.read(*place) : Bytes(zeros, sizeof zeros);
            // The file can lack them.
            if (!bytes.size)
                break;
            const uint64_t size = std::min<uint64_t>(part.end - at, bytes.size);
            goes_on = visit(touch, &view, view.first + size_t(at), view.first + size_t(at + size),
                            bytes.data);
            if (!goes_on)
                break;
            at += size;
            if (place)
                place->offset += size;
        }
        return goes_on;
    };
    const auto pass_contents = [&](const rxt::Event &event, Touch &touch)
    {
        const auto told = std::get<rxt::ContentsEvent>(*rxt::decode_system_event(event));
        touch.kind = Touch::Kind::contents;
        touch.is_physical = translations_ != nullptr;
        touch.address = told.address;
        touch.size = told.length;
        if (!is_in_time(touch))
            return;
        const auto show = [&](const View &view) { return pass_told(touch, told.place, view); };
        if (translations_)
            // Until one of them returns false.
            (void)std::all_of(places_.begin(), places_.end(), show);
        else
            views.each(touch.address, touch.size, show);
    };
    // Passes the events before an instruction.
    const auto pass = [&](uint32_t position)
    {
        for (; next < events.size() && events[next].position == position; ++next)
        {
            const rxt::Event &event = events[next];
            if (event.is_transfer())
                break;
            Touch touch;
            touch.number = count++;
            touch.time = time_before(position);
            touch.kind = Touch::Kind::change;
            touch.address = event.value;
            switch (event.code)
            {
            case rxt::EventCode::memory:
                touch.size = event.bytes.size;
                touch.bytes = event.bytes.data;
                pass_touch(touch);
                break;
            case rxt::EventCode::memory_unknown:
                touch.size = event.length;
                if (event.length != ~uint64_t(0))
                    pass_touch(touch);
                else if (views.is_here())
                    pass_everywhere(touch);
                break;
            case rxt::EventCode::window:
            case rxt::EventCode::gap:
                touch.kind = Touch::Kind::gap;
                pass_everywhere(touch);
                break;
            default:
                if (translations_ && uint16_t(event.code) == rxt::system_code::stored)
                    pass_store(event, touch);
                else if (uint16_t(event.code) == rxt::system_code::contents)
                    pass_contents(event, touch);
                break;
            }
            views.pass(event, next);
        }
    };
    if (!plan.has_accesses)
    {
        while (goes_on && next < events.size() && time_before(events[next].position) < end)
        {
            pass(events[next].position);
            while (next < events.size() && events[next].is_transfer())
                ++next;
        }
        return;
    }
    const rxt::Forms &forms = store_.lane(lane_).forms;
    rxt::Replay replay(chunk, forms, store_.recording().config().architecture);
    uint32_t position = 0;
    const auto visit_access = [&](bool write, uint64_t address, uint64_t size, const uint8_t *bytes)
    {
        Touch touch;
        touch.number = count++;
        touch.kind = write ? Touch::Kind::write : Touch::Kind::read;
        touch.time = time_of(position);
        touch.address = address;
        touch.size = size;
        touch.bytes = bytes;
        pass_touch(touch);
    };
    for (;; ++position)
    {
        if (time_before(position) < end)
            pass(position);
        if (!goes_on || position == chunk.instructions() || time_of(position) >= end)
            return;
        if (next < events.size() && events[next].position == position)
        {
            replay.prepare();
            next = visit_transfers(events, next, replay, visit_access);
        }
        rxt::Replay::Step step;
        replay.step(step);
        visit_accesses(forms[chunk.forms()[step.local_form]], step.values, visit_access);
    }
}

bool MemoryWalk::is_used(const rxt::Index &group, size_t number, const Matters &matters,
                         bool wants_reads) const
{
    std::shared_ptr<const rxt::UsedBytes> used;
    // Whether the chunk uses a byte of a page that matters. The page is given by
    // its position in the index.
    const auto check = [&](size_t at, const View &view)
    {
        const rxt::Index::PageEntry &page = group.pages[at];
        if (!(wants_reads && page.reads.contains(number)) && !page.changes.contains(number))
            return false;
        if (!used)
            used = store_.used_bytes(lane_, size_t(group.first / rxt::index_group));
        const rxt::SpanLists::List spans = used->get(at, number);
        return spans.size()
                   ? std::any_of(
                         spans.begin(), spans.end(), [&](const rxt::ByteSpan &span)
                         { return does_matter(view, page.number, span.begin, span.end, matters); })
                   : does_matter(view, page.number, 0, rxt::page_size, matters);
    };
    const uint32_t chunk = uint32_t(group.first + number);
    for (const View &place : places_)
    {
        if (!translations_)
        {
            const uint64_t last = page_of(place.address + (place.size - 1));
            for (size_t at = group.page_from(page_of(place.address));
                 at < group.pages.size() && group.pages[at].number <= last; ++at)
                if (check(at, place))
                    return true;
            continue;
        }
        const uint64_t frame = page_of(place.address);
        if (!does_matter(place, frame, 0, rxt::page_size, matters))
            continue;
        for (const Translations::Use &use : translations_->uses(lane_, frame))
        {
            if (!use.holds_in(chunk))
                continue;
            const size_t at = group.page_from(use.number);
            if (at < group.pages.size() && group.pages[at].number == use.number &&
                check(at, {use.number << rxt::page_bits | offset_of(place.address), place.size,
                           place.first}))
                return true;
        }
    }
    return false;
}

std::optional<MemoryWalk::Plan> MemoryWalk::plan(uint32_t chunk, const Matters &matters,
                                                 bool wants_reads) const
{
    const Store::LaneData &lane = store_.lane(lane_);
    const rxt::Index &group = lane.index[chunk / rxt::index_group];
    const size_t number = chunk % rxt::index_group;
    Plan plan;
    plan.segment = lane.segments[chunk];
    if (is_used(group, number, matters, wants_reads))
    {
        const std::optional<std::optional<uint32_t>> space = history_.only_space(plan.segment);
        plan.has_accesses = translations_ || !space || *space == space_;
        return plan;
    }
    plan.has_accesses = false;
    const auto is_told = [&](const View &place)
    {
        const uint64_t page = page_of(place.address);
        return does_matter(place, page, 0, offset_of(place.address) + place.size, matters) &&
               (history_.has_contents(plan.segment, place.address, place.size) ||
                (translations_ && translations_->has_store(lane_, page, chunk)));
    };
    if (group.chunks[number].barrier || std::any_of(places_.begin(), places_.end(), is_told))
        return plan;
    return std::nullopt;
}

std::optional<MappedMemory> MemoryWalk::find_mapping(uint64_t address) const
{
    return history_.find_memory(lane_, instruction_, space_, address);
}

bool MemoryWalk::is_shared(uint64_t address) const
{
    const std::optional<MappedMemory> memory = find_mapping(address);
    return memory && (memory->access & rxt::access::shared);
}

bool MemoryWalk::is_any_shared() const
{
    if (translations_)
        return false;
    for (const View &place : places_)
        for (uint64_t next = 0; next < place.size;
             next += rxt::page_size - offset_of(place.address + next))
            if (is_shared(place.address + next))
                return true;
    return false;
}
} // namespace chernobog::trace
