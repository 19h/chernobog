#include "text_finder.hpp"
#include "bytes.hpp"
#include "common/simd.h"
#include <algorithm>
#include <cstring>

namespace chernobog::trace
{
namespace
{
constexpr uint64_t even = 0x5555555555555555;
constexpr std::array<TextEncoding, 3> encodings{TextEncoding::utf8, TextEncoding::utf16_le,
                                                TextEncoding::utf16_be};

// A set of `size` bytes of a line from `offset` on.
uint64_t bits_of(size_t offset, size_t size)
{
    return (size >= 64 ? ~uint64_t(0) : (uint64_t(1) << size) - 1) << offset;
}

// Both bytes of all pairs whose first one is in the set.
uint64_t both(uint64_t first) { return first | first << 1; }

// Without branches, so that the compiler can look at many bytes at once.
constexpr bool is_ascii(uint8_t byte)
{
    return ((byte >= 0x20) & (byte < 0x7f)) | (byte == '\t') | (byte == '\n') | (byte == '\r');
}

// The set of those among 64 bytes that fit.
template <typename Fits> uint64_t find_bytes(const uint8_t *bytes, Fits fits)
{
    uint8_t flags[64];
    for (size_t at = 0; at < 64; ++at)
        flags[at] = fits(bytes[at]);
    uint64_t set = 0;
    // The product moves the lowest bits of eight bytes to its top.
    for (size_t at = 0; at < 64; at += 8)
        set |= (load_little64(flags + at) * 0x0102040810204080) >> 56 << at;
    return set;
}

// The bytes of a set that can belong to at least `least` consecutive ones, where
// those at the ends of the line can go on.
uint64_t keep_long(uint64_t set, unsigned least)
{
    uint64_t starts = set;
    for (unsigned more = 1; more < least; ++more)
        starts &= set >> more | ~(~uint64_t(0) >> more);
    uint64_t kept = set & ~(set + 1);
    for (unsigned more = 0; more < least; ++more)
        kept |= starts << more;
    return kept & set;
}

// Calls `visit` with the position of each bit.
template <typename Visit> void each_bit(uint64_t bits, Visit visit)
{
    for (; bits; bits &= bits - 1)
        visit(size_t(simd::ctz64(bits)));
}

unsigned unit_of(TextEncoding encoding) { return encoding == TextEncoding::utf8 ? 1 : 2; }
} // namespace

// What a text needs to know about its bytes.
struct TextFinder::Facts
{
    // Since when one of them is known, and all of them.
    Time seen = ~Time(0), complete = 0;
    // When the last one was written that was not there before, and the first one of
    // the last reads and writes.
    Time made = 0, read = ~Time(0), written = ~Time(0);
    Time last = 0;
    bool is_written = true, is_from_outside = true;
    // Whether they were only used by twos.
    bool is_halved = true;
    // Of the last byte.
    bool is_fresh = false;
};

// What it needs to know about the character before or behind it.
struct TextFinder::Border
{
    FoundText::Edge edge = FoundText::Edge::unknown;
    // Since when it is known, and when it replaced a character of the text or
    // something that nobody knows.
    Time seen = ~Time(0), cut = 0, unsure = 0;
    // Since when it is none, if that is known.
    Time ended = 0;
};

TextFinder::TextFinder(Options options, Found found)
    : options_(std::move(options)), found_(std::move(found))
{
    rebuild_slots(1024);
}

// ---- Bytes that can belong to texts ----

uint64_t TextFinder::find_utf16(const Line &line, uint64_t usable, bool is_big_endian)
{
    const uint64_t pairs = usable & usable >> 1 & even;
    if (!pairs)
        return 0;
    const uint64_t zeros = find_bytes(line.bytes, [](uint8_t byte) { return byte == 0; });
    const uint64_t halves = line.halves & line.halves >> 1;
    if (!(zeros | halves))
        return 0;
    const uint64_t latin =
        find_bytes(line.bytes, [](uint8_t byte) { return is_ascii(byte) | (byte >= 0xa0); });
    if (is_big_endian)
        return both(pairs & zeros & latin >> 1);
    uint64_t parts = pairs & latin & zeros >> 1;
    // Other characters need something that tells them from numbers.
    each_bit(pairs & halves & ~parts,
             [&](size_t at)
             {
                 const uint32_t unit = line.bytes[at] | uint32_t(line.bytes[at + 1]) << 8;
                 parts |= uint64_t(unit >= 0xa0 && (unit < 0xe000 || unit >= 0xf900)) << at;
             });
    return both(parts);
}

uint64_t TextFinder::find_parts(const Line &line, uint64_t usable, TextEncoding encoding)
{
    if (encoding != TextEncoding::utf8)
        return find_utf16(line, usable, encoding == TextEncoding::utf16_be);
    // This includes all bytes of longer characters.
    return usable & find_bytes(line.bytes, [](uint8_t byte)
                               { return is_ascii(byte) | ((byte >= 0x80) & (byte < 0xf5)); });
}

// ---- Lines ----

size_t TextFinder::slot_of(uint32_t space, uint64_t number, size_t slots)
{
    const uint64_t mixed = (number ^ uint64_t(space) << 40) * 0x9e3779b97f4a7c15;
    return size_t(mixed >> 32) & (slots - 1);
}

TextFinder::Line *TextFinder::find(uint32_t space, uint64_t number)
{
    if (recent_ < lines_.size() && lines_[recent_].number == number &&
        lines_[recent_].space == space)
        return &lines_[recent_];
    for (size_t slot = slot_of(space, number, slots_.size());;
         slot = (slot + 1) & (slots_.size() - 1))
    {
        if (!slots_[slot])
            return nullptr;
        Line &line = lines_[slots_[slot] - 1];
        if (line.number == number && line.space == space)
        {
            recent_ = slots_[slot] - 1;
            return &line;
        }
    }
}

TextFinder::Line &TextFinder::find_or_add(uint32_t space, uint64_t number)
{
    if (Line *const line = find(space, number))
        return *line;
    Line &line = lines_.emplace_back();
    line.number = number;
    line.space = space;
    recent_ = uint32_t(lines_.size() - 1);
    if (2 * lines_.size() > slots_.size())
        rebuild_slots(2 * slots_.size());
    else
        add_slot(recent_);
    return line;
}

void TextFinder::add_slot(uint32_t position)
{
    const Line &line = lines_[position];
    size_t slot = slot_of(line.space, line.number, slots_.size());
    while (slots_[slot])
        slot = (slot + 1) & (slots_.size() - 1);
    slots_[slot] = position + 1;
}

void TextFinder::rebuild_slots(size_t count)
{
    stale_ = {};
    slots_.assign(count, 0);
    for (uint32_t position = 0; position < lines_.size(); ++position)
        add_slot(position);
}

void TextFinder::make_room(Time time)
{
    report_all();
    const Time oldest = time - std::min(time, recent);
    lines_.erase(std::remove_if(lines_.begin(), lines_.end(),
                                [oldest](const Line &line) { return line.last < oldest; }),
                 lines_.end());
    if (lines_.size() > max_lines / 2)
        lines_.clear();
    rebuild_slots(slots_.size());
}

// ---- Uses of memory ----

uint64_t TextFinder::find_changes(const Line &line, size_t offset, const uint8_t *bytes,
                                  size_t size)
{
    if (!std::memcmp(line.bytes + offset, bytes, size))
        return 0;
    uint64_t changes = 0;
    for (size_t at = 0; at < size; ++at)
        changes |= uint64_t(line.bytes[offset + at] != bytes[at]) << (offset + at);
    return changes & line.known;
}

void TextFinder::store(Line &line, Use use, size_t offset, const uint8_t *bytes, size_t size,
                       bool is_half, uint64_t changes, Time time)
{
    const uint64_t used = bits_of(offset, size), appeared = changes | (used & ~line.known);
    if (appeared)
    {
        line.cut &= ~appeared;
        line.unsure &= ~appeared;
        if (use != Use::read)
            line.unsure |= appeared & ~line.known;
        const auto is_part = [&line](size_t at)
        { return is_ascii(line.bytes[at]) || line.bytes[at] >= 0x80; };
        each_bit(changes, [&](size_t at) { line.cut |= uint64_t(is_part(at)) << at; });
        std::memcpy(line.bytes + offset, bytes, size);
        line.written &= ~appeared;
        line.outside &= ~appeared;
        line.halves &= ~appeared;
        line.others &= ~appeared;
        line.made &= ~appeared;
        if (use != Use::read)
            line.made |= appeared;
        each_bit(appeared,
                 [&](size_t at)
                 {
                     line.since[at] = time;
                     line.read[at] = line.write[at] = 0;
                     // It stays when something else follows the zero.
                     if (!(line.known >> at & 1))
                         line.ended[at] = 0;
                     if ((line.cut | line.unsure) >> at & 1 &&
                         !(is_part(at) && line.bytes[at] < 0xf5))
                         line.ended[at] = time;
                 });
    }
    line.known |= used;
    for (uint64_t &fresh : line.fresh)
        fresh |= used;
    (is_half ? line.halves : line.others) |= used;
    if (use == Use::write)
        line.written |= used;
    if (use == Use::outside)
        line.outside |= used;
    std::fill_n((use == Use::read ? line.read : line.write) + offset, size, time);
    line.last = time;
}

void TextFinder::see(uint32_t space, Use use, uint64_t address, const uint8_t *bytes, uint64_t size,
                     Time time)
{
    now_ = time;
    // A large change comes in parts.
    constexpr uint64_t most = max_lines / 4 * line_size;
    for (; size > most; address += most, bytes += most, size -= most)
        see(space, use, address, bytes, most, time);
    if (lines_.size() + size / line_size + 2 > max_lines)
        make_room(time);

    const bool is_half = size == 2 && !(address & 1);
    const auto each_line = [&](const auto &visit)
    {
        for (uint64_t done = 0; done < size;)
        {
            const size_t offset = (address + done) % line_size;
            const size_t count = size_t(std::min<uint64_t>(size - done, line_size - offset));
            visit((address + done) / line_size, offset, bytes + done, count);
            done += count;
        }
    };
    // Everything that ends now had the old contents.
    const Range change{address, address + size};
    const bool is_divided = address % line_size + size > line_size;
    if (is_divided)
        each_line(
            [&](uint64_t number, size_t offset, const uint8_t *part, size_t count)
            {
                if (const Line *const line = find(space, number))
                    if (const uint64_t changes = find_changes(*line, offset, part, count))
                        settle(space, number, changes, change);
            });
    each_line(
        [&](uint64_t number, size_t offset, const uint8_t *part, size_t count)
        {
            const uint64_t changes = find_changes(find_or_add(space, number), offset, part, count);
            if (changes && !is_divided)
                settle(space, number, changes, change);
            store(find_or_add(space, number), use, offset, part, count, is_half, changes, time);
        });
    end_stale(space, change);
}

void TextFinder::forget(uint32_t space, uint64_t address, uint64_t size, Time time)
{
    now_ = time;
    if (!size)
        return;
    const uint64_t last = address + (size - 1);
    const auto forget_part = [&](uint64_t number)
    {
        const uint64_t base = number * line_size;
        const uint64_t begin = std::max(base, address), end = std::min(base + line_size - 1, last);
        const uint64_t bytes = bits_of(size_t(begin - base), size_t(end - begin + 1));
        const Line *const line = find(space, number);
        if (!line || !(line->known & bytes))
            return;
        settle(space, number, line->known & bytes, {address, last + 1});
        Line &changed = *find(space, number);
        changed.known &= ~bytes;
        for (uint64_t &fresh : changed.fresh)
            fresh &= ~bytes;
    };
    stale_ = {};
    if (size / line_size <= lines_.size())
    {
        for (uint64_t number = address / line_size; number <= last / line_size; ++number)
            forget_part(number);
        return;
    }
    for (size_t position = 0; position < lines_.size(); ++position)
        if (lines_[position].space == space && lines_[position].number >= address / line_size &&
            lines_[position].number <= last / line_size)
            forget_part(lines_[position].number);
}

void TextFinder::forget_all()
{
    report_all();
    lines_.clear();
    rebuild_slots(slots_.size());
}

// ---- Texts that end ----

void TextFinder::settle(uint32_t space, uint64_t number, uint64_t changes, const Range &change)
{
    const Line &line = *find(space, number);
    const uint64_t texts =
        keep_long(find_parts(line, line.known, TextEncoding::utf8), min_characters) |
        keep_long(find_parts(line, line.known, TextEncoding::utf16_le), 2 * min_characters) |
        keep_long(find_parts(line, line.known, TextEncoding::utf16_be), 2 * min_characters);
    // The characters around a text can change, too. For those at the ends of the
    // line, it can be in another one.
    changes &= texts | texts << 1 | texts << 2 | texts >> 1 | texts >> 2 | 3 | uint64_t(3) << 62;
    uint64_t done[encodings.size()] = {};
    for (; changes; changes &= changes - 1)
        settle_byte(space, number * line_size + uint64_t(simd::ctz64(changes)), change, done);
}

void TextFinder::settle_byte(uint32_t space, uint64_t address, const Range &change, uint64_t *done)
{
    for (const TextEncoding encoding : encodings)
    {
        const unsigned unit = unit_of(encoding);
        const uint64_t at = address & ~uint64_t(unit - 1);
        uint64_t &end = done[size_t(encoding)];
        if (at < end)
            continue;
        const Line &line = *find(space, at / line_size);
        const uint64_t bits = bits_of(size_t(at % line_size), unit);
        if ((find_parts(line, line.known, encoding) & bits) == bits)
        {
            end = settle_text(space, encoding, at, at, change);
            continue;
        }
        // It can become a part of the texts next to it.
        if (at && at != end)
            settle_text(space, encoding, at, at - unit, change);
        end = settle_text(space, encoding, at + unit, at + unit, change);
    }
}

uint64_t TextFinder::settle_text(uint32_t space, TextEncoding encoding, uint64_t from,
                                 uint64_t inside, const Range &change)
{
    Stale &stale = stale_[size_t(encoding)];
    if (stale.space == space && inside >= stale.range.begin && inside < stale.range.end)
        return stale.range.end;
    // What is around the change tells about most copies.
    const Range near{walk_back(space, from, encoding, from - change.begin + line_size),
                     walk_on(space, inside, encoding, change.end - inside + line_size).end};
    if (near.begin < near.end && is_new(space, near, unit_of(encoding)))
        return near.end;
    const auto [end, last] = walk_on(space, inside, encoding);
    if (last == inside)
    {
        if (end != inside)
            stale = {space, {inside, end}};
        return end;
    }
    const Range range{walk_back(space, from, encoding), last};
    make_stale(space, encoding, range, report(space, encoding, range, true));
    return end;
}

bool TextFinder::is_new(uint32_t space, const Range &range, unsigned unit)
{
    uint64_t written = 0;
    each_part(space, range,
              [&](const Line &line, size_t offset, size_t count)
              {
                  uint64_t bytes = 0;
                  for (size_t at = offset; at < offset + count; ++at)
                      bytes |= uint64_t(now_ - line.since[at] < least_life && !line.read[at]) << at;
                  written |= bytes & line.made;
              });
    if (written)
        return true;
    // Whether a character around it replaced one, and the next one was not read since
    // then.
    const auto is_cut = [&](uint64_t begin, uint64_t next)
    {
        const Line *const text = find(space, next / line_size);
        const Time read = text->read[next % line_size];
        for (uint64_t address = begin; address != begin + unit; ++address)
        {
            const Line *const line = find(space, address / line_size);
            const size_t at = size_t(address % line_size);
            if (line && line->cut >> at & 1 && now_ - line->since[at] < least_life &&
                read <= line->since[at])
                return true;
        }
        return false;
    };
    return is_cut(range.begin - unit, range.begin) || is_cut(range.end, range.end - 1);
}

void TextFinder::end_stale(uint32_t space, const Range &change)
{
    for (Stale &stale : stale_)
    {
        auto &[begin, end] = stale.range;
        if (stale.space != space || change.end <= begin || change.begin > end)
            continue;
        // Bytes before a fresh one belong to its text.
        begin = change.begin <= begin ? std::min(change.end, end) : end;
    }
}

uint64_t TextFinder::walk_back(uint32_t space, uint64_t address, TextEncoding encoding,
                               uint64_t limit)
{
    const uint64_t end = address;
    while (address && end - address < limit)
    {
        const Line *const line = find(space, (address - 1) / line_size);
        if (!line)
            break;
        // The bytes of the line before the address, the last one at the top.
        const unsigned before = unsigned((address - 1) % line_size) + 1;
        const uint64_t others = ~(find_parts(*line, line->known, encoding) << (line_size - before));
        const unsigned count = std::min(unsigned(simd::clz64(others)), before);
        address -= count;
        if (count < before)
            break;
    }
    return address;
}

TextFinder::Walk TextFinder::walk_on(uint32_t space, uint64_t address, TextEncoding encoding,
                                     uint64_t limit)
{
    // A text does not go on behind so many bytes that nothing has used again.
    constexpr uint64_t most = 4096;
    Walk walk{address, address};
    while (walk.end - walk.last < most && walk.end - address < limit)
    {
        const Line *const line = find(space, walk.end / line_size);
        if (!line)
            break;
        const unsigned offset = unsigned(walk.end % line_size), behind = line_size - offset;
        const uint64_t others = ~(find_parts(*line, line->known, encoding) >> offset);
        const unsigned count = std::min(unsigned(simd::ctz64(others)), behind);
        const uint64_t bytes = count ? bits_of(offset, count) : 0;
        if (const uint64_t fresh = line->fresh[size_t(encoding)] & bytes)
            walk.last = walk.end - offset + 64 - uint64_t(simd::clz64(fresh));
        walk.end += count;
        if (count < behind || !walk.end)
            break;
    }
    return walk;
}

template <typename Visit>
void TextFinder::each_part(uint32_t space, const Range &range, Visit visit)
{
    for (uint64_t address = range.begin; address < range.end;)
    {
        const size_t offset = size_t(address % line_size);
        const size_t count = size_t(std::min<uint64_t>(range.end - address, line_size - offset));
        visit(*find(space, address / line_size), offset, count);
        address += count;
    }
}

void TextFinder::make_stale(uint32_t space, TextEncoding encoding, const Range &range, Time until)
{
    if (!until)
        return;
    each_part(space, range,
              [&](Line &line, size_t offset, size_t count)
              {
                  uint64_t &fresh = line.fresh[size_t(encoding)];
                  each_bit(fresh & bits_of(offset, count),
                           [&](size_t at)
                           {
                               const Time last = std::max(line.since[at], line.write[at]);
                               fresh &= ~(uint64_t(last <= until) << at);
                           });
              });
}

// ---- Finding texts ----

void TextFinder::report_all()
{
    std::vector<uint32_t> order(lines_.size());
    for (uint32_t position = 0; position < order.size(); ++position)
        order[position] = position;
    std::sort(order.begin(), order.end(),
              [this](uint32_t first, uint32_t second)
              {
                  const Line &one = lines_[first], &other = lines_[second];
                  return one.space != other.space ? one.space < other.space
                                                  : one.number < other.number;
              });
    for (const TextEncoding encoding : encodings)
        report_lines(order, encoding);
}

void TextFinder::report_lines(const std::vector<uint32_t> &order, TextEncoding encoding)
{
    // Bytes that follow each other, from `begin` to behind the last line.
    std::optional<uint64_t> begin;
    uint32_t space = 0;
    const auto close = [&](uint64_t end)
    {
        if (begin)
            report_run(space, encoding, {*begin, end});
        begin.reset();
    };
    const Line *before = nullptr;
    for (const uint32_t position : order)
    {
        const Line &line = lines_[position];
        const uint64_t base = line.number * line_size;
        if (before && (before->space != line.space || before->number + 1 != line.number))
            close((before->number + 1) * line_size);
        before = &line;
        space = line.space;
        const uint64_t parts = find_parts(line, line.known, encoding);
        for (unsigned at = 0; at < line_size;)
        {
            const uint64_t rest = parts >> at;
            if (rest & 1)
            {
                if (!begin)
                    begin = base + at;
                at += unsigned(std::min<size_t>(size_t(simd::ctz64(~rest)), line_size - at));
                continue;
            }
            close(base + at);
            at += unsigned(std::min<size_t>(size_t(simd::ctz64(rest)), line_size - at));
        }
    }
    if (before)
        close((before->number + 1) * line_size);
}

void TextFinder::report_run(uint32_t space, TextEncoding encoding, Range range)
{
    // What follows the last fresh byte is from a text before.
    uint64_t end = range.begin;
    each_part(space, range,
              [&](const Line &line, size_t offset, size_t count)
              {
                  if (const uint64_t fresh = line.fresh[size_t(encoding)] & bits_of(offset, count))
                      end = line.number * line_size + 64 - uint64_t(simd::clz64(fresh));
              });
    report(space, encoding, {range.begin, end}, false);
}

TextFinder::Time TextFinder::report(uint32_t space, TextEncoding encoding, const Range &range,
                                    bool is_over)
{
    const unsigned unit = unit_of(encoding);
    if (range.end - range.begin < min_characters * unit)
        return 0;
    Time complete = 0;
    std::vector<uint8_t> bytes;
    bytes.reserve(size_t(range.end - range.begin));
    each_part(space, range, [&](const Line &line, size_t offset, size_t count)
              { bytes.insert(bytes.end(), line.bytes + offset, line.bytes + offset + count); });
    // Bytes that are no character divide it.
    for (size_t at = 0; at < bytes.size();)
    {
        const size_t begin = at;
        while (at < bytes.size())
        {
            const unsigned size = read_character(encoding, &bytes[at], bytes.size() - at).size;
            if (!size)
                break;
            at += size;
        }
        if (at != begin)
            complete = std::max(complete, report_text(space, encoding,
                                                      {range.begin + begin, range.begin + at},
                                                      &bytes[begin], is_over));
        at += unit;
    }
    return complete;
}

TextFinder::Time TextFinder::report_text(uint32_t space, TextEncoding encoding, const Range &range,
                                         const uint8_t *bytes, bool is_over)
{
    const unsigned unit = unit_of(encoding);
    const size_t size = size_t(range.end - range.begin);
    FoundText text;
    const Facts facts = collect(space, encoding, range);
    const Time written = facts.is_written ? facts.written : facts.seen;
    const Border before = look_around(space, encoding, range.begin - unit, written);
    const Border behind = look_around(space, encoding, range.end, written);
    // It is not older than the changes that cut it out of another text.
    const Time cut = std::max(before.cut, behind.cut), begin = std::max(facts.complete, cut);
    // While a text is copied, memory can have parts of it together with others.
    const bool is_new = is_over && now_ - begin < least_life;
    const Time done = is_new ? 0 : begin;
    text.is_read = facts.read > std::max(facts.made, cut);
    // The end of a text whose begin was replaced is no text of its own.
    const bool was_put =
        facts.is_written && facts.is_fresh && !is_new && facts.written >= before.cut;
    if (!text.is_read && !was_put)
        return done;
    // More of it can have been there before the characters around it were written, if
    // nobody has read it since then.
    const auto is_sure = [&](const Border &border)
    { return !border.unsure || facts.read > border.unsure; };
    text.begin = is_sure(before) ? before.edge : FoundText::Edge::unknown;
    text.end = is_sure(behind) ? behind.edge : FoundText::Edge::unknown;
    // But a zero that comes with a text ends it when both stay.
    if (behind.edge == FoundText::Edge::zero && text.end != behind.edge && was_put &&
        behind.unsure < facts.last + least_life && (!is_over || now_ - behind.unsure >= least_life))
    {
        text.end = behind.edge;
        text.is_read = false;
    }
    const TextLook look = look_at(encoding, bytes, size);
    if (!look.is_plausible ||
        look.characters <
            (text.end == FoundText::Edge::zero ? min_characters : min_open_characters))
        return done;
    // Numbers can look like texts, too.
    const size_t odd = size_t(range.begin % 2);
    if (encoding == TextEncoding::utf8 && facts.is_halved &&
        (look.characters < min_open_characters || do_ascend(encoding, bytes + odd, size - odd)))
        return done;
    if (are_addresses(space, range))
        return done;
    text.is_written = facts.is_written;
    text.is_from_outside = facts.is_written && facts.is_from_outside;
    text.space = space;
    text.address = range.begin;
    text.encoding = encoding;
    text.begun = facts.seen;
    text.seen = std::min({facts.seen, before.seen, behind.seen});
    text.first = facts.complete;
    // Until its end was written, it was the begin of something longer, or could be.
    if (text.end != FoundText::Edge::unknown || is_sure(behind))
        text.first = std::max(text.first, behind.ended);
    text.last = std::max(facts.last, text.first);
    text.size = size;
    text.bytes.assign(bytes, bytes + std::min(size, max_text));
    found_(std::move(text));
    return facts.complete;
}

TextFinder::Facts TextFinder::collect(uint32_t space, TextEncoding encoding, const Range &range)
{
    Facts facts;
    each_part(space, range,
              [&](const Line &line, size_t offset, size_t count)
              {
                  const uint64_t used = bits_of(offset, count);
                  for (size_t at = offset; at < offset + count; ++at)
                  {
                      facts.seen = std::min(facts.seen, line.since[at]);
                      facts.complete = std::max(facts.complete, line.since[at]);
                      facts.read = std::min(facts.read, line.read[at]);
                      facts.written = std::min(facts.written, line.write[at]);
                      facts.last = std::max({facts.last, line.read[at], line.write[at]});
                  }
                  each_bit(line.made & used,
                           [&](size_t at) { facts.made = std::max(facts.made, line.since[at]); });
                  facts.is_written &= !(used & ~(line.written | line.outside));
                  facts.is_from_outside &= !(used & ~line.outside);
                  facts.is_halved &= !(used & line.others);
                  facts.is_fresh = line.fresh[size_t(encoding)] >> (offset + count - 1) & 1;
              });
    return facts;
}

TextFinder::Border TextFinder::look_around(uint32_t space, TextEncoding encoding, uint64_t address,
                                           Time written)
{
    Border border;
    const unsigned unit = unit_of(encoding);
    border.edge = edge_at(space, address, unit);
    for (const uint64_t end = address + unit; address != end; ++address)
    {
        const Line *const line = find(space, address / line_size);
        const size_t at = size_t(address % line_size);
        if (!line || !(line->known >> at & 1))
            continue;
        border.seen = std::min(border.seen, line->since[at]);
        if (line->cut >> at & 1)
            border.cut = std::max(border.cut, line->since[at]);
        border.ended = std::max(border.ended, line->ended[at]);
        if (line->unsure >> at & 1 && line->since[at] > written)
            border.unsure = std::max(border.unsure, line->since[at]);
        // The rest of a text that was used without it.
        if (find_parts(*line, line->known, encoding) >> at & 1)
            border.edge = FoundText::Edge::unknown;
    }
    return border;
}

std::optional<uint8_t> TextFinder::byte_at(uint32_t space, uint64_t address)
{
    const Line *const line = find(space, address / line_size);
    const size_t offset = size_t(address % line_size);
    if (!line || !(line->known >> offset & 1))
        return std::nullopt;
    return line->bytes[offset];
}

FoundText::Edge TextFinder::edge_at(uint32_t space, uint64_t address, unsigned size)
{
    bool is_zero = true;
    for (unsigned at = 0; at < size; ++at)
    {
        const std::optional<uint8_t> byte = byte_at(space, address + at);
        if (!byte)
            return FoundText::Edge::unknown;
        is_zero &= !*byte;
    }
    return is_zero ? FoundText::Edge::zero : FoundText::Edge::other;
}

bool TextFinder::are_addresses(uint32_t space, const Range &range)
{
    // Some words are enough to tell.
    constexpr unsigned most = 8;
    uint64_t address = range.begin & ~uint64_t(options_.word - 1);
    for (unsigned count = 0; count < most && address < range.end; ++count)
    {
        uint64_t word = 0;
        for (unsigned at = 0; at < options_.word; ++at, ++address)
        {
            const std::optional<uint8_t> byte = byte_at(space, address);
            if (!byte)
                return false;
            word |= uint64_t(*byte) << (8 * at);
        }
        if (!options_.is_address(word))
            return false;
    }
    return true;
}
} // namespace chernobog::trace
