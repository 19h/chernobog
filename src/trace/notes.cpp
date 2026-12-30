#include "notes.hpp"
#include "observation.hpp"
#include "report_parts.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace chernobog::trace
{
namespace
{
const std::string separator = u8" \u00b7 ", times = u8" \u00d7 ", dash = u8"\u2013",
                  arrow = u8"\u2192 ", ellipsis = u8"\u2026";
// How many different values a line shows with their counts.
constexpr size_t listed_values = 3;
// What a line shows at most.
constexpr size_t most_notes = 6, most_width = 160;

constexpr const char *mode_names[] = {"off", "minimal", "standard", "detailed", "historical"};

// With a comma after each three digits.
std::string count_text(uint64_t count)
{
    std::string text = std::to_string(count);
    for (size_t at = text.size(); at > 3; at -= 3)
        text.insert(at - 3, 1, ',');
    return text;
}

std::string count_text(uint64_t count, const std::string &one, const std::string &several)
{
    return count_text(count) + ' ' + (count == 1 ? one : several);
}

std::string event_text(uint64_t event) { return '#' + count_text(event); }

std::string hexadecimal(uint64_t number) { return *Value::address(number).get_text(); }

std::string signed_text(int64_t number)
{
    // Larger numbers are rarely amounts.
    constexpr int64_t most = int64_t(1) << 32;
    return number > -most && number < most ? std::to_string(number) : hexadecimal(uint64_t(number));
}

int64_t extend_sign(uint64_t number, size_t size)
{
    const unsigned unused = size < 8 ? unsigned(64 - 8 * size) : 0;
    return int64_t(number << unused) >> unused;
}

std::string float_text(const ObservedValue &value)
{
    double number = 0;
    if (value.bytes.size() == sizeof(float))
    {
        const uint32_t bits = uint32_t(value.number());
        float narrow = 0;
        std::memcpy(&narrow, &bits, sizeof narrow);
        number = double(narrow);
    }
    else
    {
        const uint64_t bits = value.number();
        std::memcpy(&number, &bits, sizeof number);
    }
    char text[40];
    std::snprintf(text, sizeof text, "%.6g", number);
    return text;
}

std::string join(const std::vector<std::string> &parts)
{
    std::string text;
    for (const std::string &part : parts)
        if (!part.empty())
            text += (text.empty() ? "" : separator) + part;
    return text;
}

class NoteWriter
{
  public:
    NoteWriter(const NoteOrder &order, const NoteFacts &facts, DatabaseReader &database)
        : order_(order), facts_(facts), database_(database), comparer_(database)
    {
    }

    std::vector<Note> write()
    {
        if (order_.mode == NoteMode::historical)
            write_last_entry();
        else
            write_entry();
        if (order_.mode == NoteMode::minimal || order_.mode == NoteMode::detailed)
            for (const FunctionText::Line &line : order_.text->lines)
                write_line(line);
        const std::vector<Site> &sites = order_.text->sites;
        for (size_t number = 0; number < sites.size(); ++number)
            if (order_.mode == NoteMode::historical)
                write_last(sites[number], facts_.sites[number]);
            else if (order_.mode != NoteMode::minimal)
                write_site(sites[number], facts_.sites[number]);
        std::stable_sort(notes_.begin(), notes_.end(), [](const Note &left, const Note &right)
                         { return left.line < right.line; });
        return std::move(notes_);
    }

  private:
    bool is_detailed() const { return order_.mode == NoteMode::detailed; }

    Observation observe(const std::vector<AddressRange> &ranges)
    {
        const uint64_t base = order_.recording->mapping.database().base;
        const ObservedCode code(facts_.coverage, base);
        Observation all;
        for (const AddressRange &range : ranges)
            all.add(code.find(range, base, comparer_));
        return all;
    }

    // `write` tells about a number of executions that completed.
    template <typename Write>
    static std::string executions_text(const Observation &all, Write write)
    {
        if (!all.matching)
            return all.different ? "other code ran here" : "not observed";
        // Those that faulted would seem to have had an effect.
        return join({write(all.highest),
                     all.failures ? count_text(all.failures) + " did not complete" : ""});
    }

    Note &add(Note::Kind kind, uint32_t line, uint64_t address, std::string text)
    {
        Note &note = notes_.emplace_back();
        note.kind = kind;
        note.line = line;
        note.address = address;
        note.text = std::move(text);
        return note;
    }

    void write_entry()
    {
        const uint64_t address = order_.text->address;
        add(Note::Kind::entry, order_.text->header, address,
            executions_text(observe({{address, address}}), [](uint64_t count)
                            { return "entered " + count_text(count, "time", "times"); }));
    }

    void write_last_entry()
    {
        if (facts_.entry)
            add(Note::Kind::entry, order_.text->header, order_.text->address,
                "entered at " + event_text(*facts_.entry));
    }

    void write_line(const FunctionText::Line &line)
    {
        if (!line.code.empty())
            add(Note::Kind::executions, line.number, line.code.front().first,
                executions_text(observe(line.code), [](uint64_t count)
                                { return count_text(count, "execution", "executions"); }));
    }

    void write_site(const Site &site, const SiteFacts &facts)
    {
        if (!facts.obstacle.empty())
        {
            // Lines with nothing to tell stay as they are.
            Note &note = add(kind_of(site), site.line, site.address, "");
            note.label = site.label;
            note.place = site.place;
            note.details = {title_of(site) + ": " + facts.obstacle};
            return;
        }
        if (site.kind == Site::Kind::branch)
            write_branch(site, facts);
        else if (site.kind == Site::Kind::call)
            write_call(site, facts);
        else
            write_value(site, facts);
    }

    static Note::Kind kind_of(const Site &site)
    {
        return site.kind == Site::Kind::branch ? Note::Kind::branch
               : site.kind == Site::Kind::call ? Note::Kind::call
                                               : Note::Kind::value;
    }

    void write_branch(const Site &site, const SiteFacts &facts)
    {
        const uint64_t all = facts.when_true + facts.when_false;
        if (!all && !facts.unclear)
            return;
        std::vector<std::string> parts;
        if (all)
            parts = {"True " + count_text(facts.when_true),
                     "False " + count_text(facts.when_false)};
        if (facts.unclear)
            parts.push_back("unknown " + count_text(facts.unclear));
        Note &note = add(Note::Kind::branch, site.line, site.address, join(parts));
        note.details = {title_of(site) + ": true " + count_text(facts.when_true) + ", false " +
                        count_text(facts.when_false)};
        if (facts.unclear)
            note.details.push_back("  " + count_text(facts.unclear) +
                                   " times it is unknown where the jump went");
    }

    // Where the program goes, or an address that something has.
    std::string address_text(const SeenValue &seen)
    {
        const uint64_t number = seen.address.value_or(seen.value.number());
        const std::string name = seen.address ? database_.name(number) : "";
        if (!name.empty())
            return name;
        return !seen.address && seen.value.is_relative ? "elsewhere" : hexadecimal(number);
    }

    void write_call(const Site &site, const SiteFacts &facts)
    {
        const Observation all = observe({{site.address, site.address}});
        const uint64_t completed = all.highest;
        if (!all.matching)
            return;
        std::vector<std::string> parts = {count_text(completed, "call", "calls")};
        if (all.failures)
            parts.push_back(count_text(all.failures) + " did not complete");
        if (site.is_indirect && facts.distinct == size_t(1))
            parts.front() += ' ' + arrow + address_text(facts.values.front());
        else if (site.is_indirect && facts.distinct != size_t(0))
            parts.push_back(distinct_text(facts) + " observed destinations");
        Note &note = add(Note::Kind::call, site.line, site.address, join(parts));
        note.label = site.label;
        note.details = {title_of(site) + ": " + join(parts)};
        if (site.is_indirect)
            add_values(note, facts, [&](const SeenValue &seen) { return address_text(seen); });
    }

    static std::string distinct_text(const SiteFacts &facts)
    {
        return facts.distinct ? count_text(*facts.distinct)
                              : "more than " + count_text(most_noted_values);
    }

    std::string value_text(const SeenValue &seen, const NumberLook &look)
    {
        const size_t size = seen.value.bytes.size();
        if (size > 8 || (look.kind == NumberLook::Kind::floating && size != 4 && size != 8))
            return wide_number({seen.value.bytes.begin(), seen.value.bytes.end()});
        const uint64_t number = seen.value.number();
        switch (look.kind)
        {
        case NumberLook::Kind::floating:
            return float_text(seen.value);
        case NumberLook::Kind::address:
            return number ? address_text(seen) : "0";
        case NumberLook::Kind::character:
            if (number >= ' ' && number <= '~')
                return std::to_string(number) + " '" + char(number) + '\'';
            break;
        default:
            // Its type can be wrong.
            if (seen.address && number >> 32)
                return address_text(seen);
            break;
        }
        return look.is_signed ? signed_text(extend_sign(number, size))
               : number >> 32 ? hexadecimal(number)
                              : std::to_string(number);
    }

    // Whether people learn something from the values without asking for more. An
    // address without a name tells them little.
    bool is_telling(const SiteFacts &facts, const NumberLook &look)
    {
        if (!facts.statistics.known || look.kind == NumberLook::Kind::floating)
            return true;
        const bool is_address = look.kind == NumberLook::Kind::address;
        if (facts.distinct && *facts.distinct <= listed_values)
            return std::any_of(facts.values.begin(), facts.values.end(),
                               [&](const SeenValue &seen)
                               {
                                   const uint64_t number = seen.value.number();
                                   if (!number || (!is_address && !(seen.address && number >> 32)))
                                       return true;
                                   return seen.address && !database_.name(*seen.address).empty();
                               });
        const auto &range = facts.statistics.range;
        if (is_address || !range)
            return !is_address;
        constexpr int64_t large = int64_t(1) << 32;
        return look.is_signed ? range->lowest_signed > -large && range->highest_signed < large
                              : range->highest < uint64_t(large);
    }

    // The values that an execution can have had, in short.
    std::string values_text(const SiteFacts &facts, const NumberLook &look)
    {
        const ValueStatistics &statistics = facts.statistics;
        if (!statistics.known)
            return "";
        if (facts.distinct == size_t(1))
            return value_text(facts.values.front(), look);
        if (facts.distinct && *facts.distinct <= listed_values)
        {
            std::vector<std::string> parts;
            for (const SeenValue &seen : facts.values)
                parts.push_back(value_text(seen, look) + times + count_text(seen.count));
            return join(parts);
        }
        const auto &range = statistics.range;
        if (!range || look.kind == NumberLook::Kind::address ||
            look.kind == NumberLook::Kind::floating)
            return distinct_text(facts) + " different values";
        if (look.is_signed)
            return signed_text(range->lowest_signed) + dash + signed_text(range->highest_signed);
        const bool is_large = range->highest >> 32;
        const auto show = [&](uint64_t number)
        { return is_large ? hexadecimal(number) : std::to_string(number); };
        return show(range->lowest) + dash + show(range->highest);
    }

    void write_value(const Site &site, const SiteFacts &facts)
    {
        const ValueStatistics &statistics = facts.statistics;
        if (!statistics.known && !statistics.unknown && !statistics.absent && !statistics.different)
            return;
        const std::string values = values_text(facts, site.look);
        std::vector<std::string> parts;
        if (!values.empty())
            parts.push_back(labelled(site, values));
        if (statistics.unknown && !values.empty())
            parts.push_back("unknown" + times + count_text(statistics.unknown));
        if (is_detailed())
        {
            if (values.empty())
                parts.push_back(labelled(site, statistics.unknown     ? "unknown"
                                               : statistics.different ? "other code ran here"
                                                                      : "none"));
            if (statistics.first)
                parts.back() += " (" + site.place + ", " + events_text(statistics) + ')';
        }
        else if (!is_telling(facts, site.look))
            parts.clear();
        Note &note = add(Note::Kind::value, site.line, site.address, join(parts));
        note.label = site.label;
        note.place = site.place;
        note.details = {title_of(site) + ": " +
                        (values.empty() ? "no known value"
                         : facts.distinct == size_t(1)
                             ? "always the same value"
                             : distinct_text(facts) + " different values")};
        if (statistics.first)
            note.details.front() += ", " + events_text(statistics);
        add_values(note, facts, [&](const SeenValue &seen) { return value_text(seen, site.look); });
        for (const auto &[count, meaning] :
             {std::pair(statistics.unknown, " times it is unknown"),
              std::pair(statistics.absent, " times there was no value"),
              std::pair(statistics.different, " times other code ran here")})
            if (count)
                note.details.push_back("  " + count_text(count) + meaning);
    }

    static std::string events_text(const ValueStatistics &statistics)
    {
        const std::string first = event_text(*statistics.first);
        return statistics.first == statistics.last ? first
                                                   : first + dash + event_text(*statistics.last);
    }

    static std::string labelled(const Site &site, const std::string &text)
    {
        return site.is_obvious || site.label.empty() ? text : site.label + ' ' + text;
    }

    template <typename Show> void add_values(Note &note, const SiteFacts &facts, Show show)
    {
        for (const SeenValue &seen : facts.values)
            note.details.push_back("  " + show(seen) + times + count_text(seen.count) + ", first " +
                                   event_text(seen.event));
        const size_t others = facts.distinct ? *facts.distinct - facts.values.size() : 0;
        if (others)
            note.details.push_back("  " + count_text(others, "other value", "other values"));
    }

    // For people who see it without the line.
    static std::string title_of(const Site &site)
    {
        const std::string where = " at " + hexadecimal(site.address);
        if (site.kind == Site::Kind::branch)
            return "condition" + where;
        const std::string name = site.label.empty() ? "" : site.label + ", ";
        if (site.kind == Site::Kind::call)
            return name + "call" + where;
        const size_t colon = site.place.find(':');
        const std::string what = site.place.substr(0, colon);
        const std::string moment = colon == std::string::npos ? "" : site.place.substr(colon + 1);
        if (what == "read" || what == "write")
            return name + "memory " + (what == "read" ? "that is read" : "that is written") + where;
        return name + what +
               (moment == "after"      ? " after the instruction"
                : moment == "returned" ? " when the call has returned"
                                       : " before the instruction") +
               where;
    }

    void write_last(const Site &site, const SiteFacts &facts)
    {
        if (!facts.last)
            return;
        const std::string event = event_text(*facts.last);
        std::string text;
        if (site.kind == Site::Kind::branch)
            text = facts.last_result ? "True" : "False";
        else if (site.kind == Site::Kind::call)
            text = site.is_indirect && facts.last_value
                       ? "called " + arrow + address_text(*facts.last_value)
                       : "called";
        else
            text = labelled(site, facts.last_value ? value_text(*facts.last_value, site.look)
                                                   : "unknown");
        Note &note = add(kind_of(site), site.line, site.address, text + " (" + event + ')');
        note.label = site.label;
        note.place = site.place;
        note.details = {title_of(site) + ": " + text + " in event " + event};
    }

    const NoteOrder &order_;
    const NoteFacts &facts_;
    DatabaseReader &database_;
    CodeComparer comparer_;
    std::vector<Note> notes_;
};

// Characters of text in UTF-8.
size_t width_of(const std::string &text)
{
    return size_t(std::count_if(text.begin(), text.end(),
                                [](char byte) { return (uint8_t(byte) & 0xc0) != 0x80; }));
}
} // namespace

const char *name_of(NoteMode mode) { return mode_names[size_t(mode)]; }

NoteMode parse_note_mode(const std::string &name)
{
    for (size_t mode = 0; mode < std::size(mode_names); ++mode)
        if (name == mode_names[mode])
            return NoteMode(mode);
    throw std::invalid_argument("\"mode\" must be \"off\", \"minimal\", \"standard\", \"detailed\" "
                                "or \"historical\", but not \"" +
                                name + "\"");
}

const char *name_of(Note::Kind kind)
{
    constexpr const char *names[] = {"entry", "executions", "branch", "call", "value"};
    return names[size_t(kind)];
}

std::vector<Note> write_notes(const NoteOrder &order, const NoteFacts &facts,
                              DatabaseReader &database)
{
    return NoteWriter(order, facts, database).write();
}

std::map<uint32_t, std::string> join_notes(const std::vector<Note> &notes)
{
    struct Line
    {
        std::vector<std::string> parts;
        size_t width = 0;
        bool is_full = false;
    };
    std::map<uint32_t, Line> lines;
    for (const Note &note : notes)
    {
        if (note.text.empty())
            continue;
        Line &line = lines[note.line];
        const size_t width = width_of(note.text) + width_of(separator);
        if (!line.is_full && line.parts.size() < most_notes &&
            (line.parts.empty() || line.width + width <= most_width))
        {
            line.parts.push_back(note.text);
            line.width += width;
        }
        else if (!line.is_full)
        {
            line.parts.push_back(ellipsis);
            line.is_full = true;
        }
    }
    std::map<uint32_t, std::string> texts;
    for (const auto &[number, line] : lines)
        texts.emplace(number, join(line.parts));
    return texts;
}
} // namespace chernobog::trace
