#include "note_differences.hpp"
#include "note_sites.hpp"
#include "note_text.hpp"
#include "observation.hpp"
#include "value_mapper.hpp"
#include "value_text.hpp"
#include <algorithm>
#include <cmath>
#include <set>

namespace chernobog::trace
{
using namespace note_text;
namespace
{
// How many different values a line lists for a side, and how many of them have details.
constexpr size_t listed_values = 4, detailed_values = 16;

// ---- Finding what both sides observed ----

// Makes the values of one recording comparable with those of others.
class CommonValueReader
{
  public:
    // The values were found with this filter. `word` is the size of an address in bytes.
    CommonValueReader(const Comparison &comparison, const ComparedPart &part,
                      const LoadedRecording &recording, const Filter &filter, size_t word,
                      Progress *progress)
        : places_(comparison.places()), part_(part), recording_(recording),
          store_(recording.store()), word_(word), has_images_(!filter.images.empty()),
          settings_(store_, progress), used_(comparison.used_pages(part.recording))
    {
    }

    // An event had the value. `is_target` tells whether a call went there.
    CommonValue read(const ObservedValue &value, bool is_target, uint64_t event)
    {
        using Kind = CommonValue::Kind;
        const uint64_t number = value.number();
        if (value.bytes.size() > sizeof(number))
            return {Kind::number, 0, checksum(value)};
        const std::optional<uint32_t> &program = places_.images().program();
        if (value.is_relative && has_images_ && program)
            return {Kind::place, *program, number};
        // The lowest numbers are something else in every program.
        if (!(is_target || value.bytes.size() == word_) || !(number >> rxt::page_bits))
            return {Kind::number, 0, number};
        if (can_be_place(number))
        {
            const CommonAddress place =
                places_.find(part_.recording, store_.segments()[store_.segment_of(event)].lane,
                             store_.instruction_of(event), settings_.setting(event).space, number);
            if (place.image != CommonPlace::outside)
                return {Kind::place, place.image, place.address};
        }
        return used_.has(number) ? CommonValue{Kind::memory, 0, 0}
                                 : CommonValue{Kind::number, 0, number};
    }

  private:
    // Most values are not, which is faster to see than where the event ran.
    bool can_be_place(uint64_t number) const
    {
        const Mapping &mapping = recording_.mapping;
        if (mapping.choice().base && number - *mapping.choice().base < mapping.database().size)
            return true;
        const std::vector<LoadedImage> &images = store_.history().images();
        return std::any_of(images.begin(), images.end(),
                           [&](const LoadedImage &image) { return image.contains(number); });
    }

    static uint64_t checksum(const ObservedValue &value)
    {
        uint64_t sum = 0xcbf29ce484222325;
        for (const uint8_t byte : value.bytes)
            sum = (sum ^ byte) * 0x100000001b3;
        return sum;
    }

    const CommonPlaces &places_;
    const ComparedPart &part_;
    const LoadedRecording &recording_;
    const Store &store_;
    const size_t word_;
    const bool has_images_;
    SettingReader settings_;
    const UsedPages &used_;
};

void widen(std::optional<ValueStatistics::Range> &all,
           const std::optional<ValueStatistics::Range> &more)
{
    if (!all || !more)
    {
        all = all ? all : more;
        return;
    }
    all->lowest = std::min(all->lowest, more->lowest);
    all->highest = std::max(all->highest, more->highest);
    all->lowest_signed = std::min(all->lowest_signed, more->lowest_signed);
    all->highest_signed = std::max(all->highest_signed, more->highest_signed);
    all->size = std::max(all->size, more->size);
}

class DifferenceFinder
{
  public:
    DifferenceFinder(const NoteOrder &order, Progress *progress)
        : order_(order), progress_(progress), sites_(order.text->sites),
          comparison_(order.comparisons->get(order.sides, progress)), found_(sites_.size())
    {
    }

    DifferenceFacts find()
    {
        DifferenceFacts facts;
        facts.comparison = comparison_;
        facts.instructions = comparison_->instructions(progress_);
        facts.is_complete = comparison_->is_complete(progress_);
        for (size_t side = 0; side < 2; ++side)
            for (size_t part = 0; part < order_.sides.sides[side].size(); ++part)
                facts.coverage[side].push_back(read(side, part));
        for (Found &found : found_)
            facts.sites.push_back(compare(std::move(found)));
        return facts;
    }

  private:
    struct Found
    {
        SiteDifference difference;
        // For each part. Missing when it cannot tell anything.
        std::array<std::vector<std::optional<ValueSet>>, 2> sets;
        // The different values of all parts. The same one can be there several times.
        std::array<std::vector<CommonValue>, 2> values;
    };

    std::vector<CoveredCode> read(size_t side, size_t number)
    {
        const LoadedRecording &recording = *order_.sides.sides[side][number].recording;
        const Store &store = recording.store();
        const ComparedPart &part = comparison_->sides()[side][number];
        FilterOrder order;
        order.filter = part.filter;
        order.is_program = true;
        std::vector<CoveredCode> coverage =
            find_coverage(*order_.text, recording, order, progress_);

        const SiteProbes sites(order_, recording);
        for (size_t site = 0; site < found_.size(); ++site)
        {
            found_[site].sets[side].emplace_back();
            if (!sites.obstacles()[site].empty())
                found_[site].difference.obstacles[side] = sites.obstacles()[site];
        }
        const std::vector<SiteProbes::Group> &groups = sites.groups();
        if (groups.empty() || coverage.empty())
        {
            // It can tell that there was nothing.
            for (const SiteProbes::Group &group : groups)
                found_[group.site].sets[side].back().emplace();
            return coverage;
        }
        const bool is_narrow = store.recording().config().architecture.isa == rxt::Isa::aarch32 ||
                               coverage.front().form->mode == 32;
        const Filter filter = make_filter(order, recording, progress_);
        CommonValueReader reader(*comparison_, part, recording, filter, is_narrow ? 4 : 8,
                                 progress_);
        ValueMapper mapper(recording, filter, true, progress_);
        const std::vector<ValueStatistics> all =
            count_values(store, filter, sites.probes(), groups.size(), usual_values, progress_);
        std::vector<std::pair<const ValueCount *, size_t>> values;
        for (size_t group = 0; group < groups.size(); ++group)
        {
            const size_t site = groups[group].site;
            SiteDifference &difference = found_[site].difference;
            widen(difference.ranges[side], all[group].range);
            found_[site].sets[side].back().emplace().add_unknown(all[group].unknown);
            difference.is_open |= !all[group].values;
            if (all[group].values)
                for (const ValueCount &value : *all[group].values)
                    values.emplace_back(&value, site);
        }
        // Neighbours need the same part of the recording, which takes long to read.
        std::stable_sort(values.begin(), values.end(), [](const auto &one, const auto &other)
                         { return one.first->first < other.first->first; });
        for (const auto &[value, site] : values)
            add(sites_[site], *value, side, reader, mapper, found_[site]);
        return coverage;
    }

    // Adds a value that a part observed at a site.
    static void add(const Site &site, const ValueCount &entry, size_t side,
                    CommonValueReader &reader, ValueMapper &mapper, Found &found)
    {
        ValueSet &set = *found.sets[side].back();
        if (site.kind == Site::Kind::branch)
        {
            if (const auto result = find_result(site, mapper.find(entry.value, entry.first)))
                set.add({{CommonValue::Kind::number, 0, *result}, entry.count, entry.first});
            return;
        }
        const CommonValue value =
            reader.read(entry.value, site.kind == Site::Kind::call, entry.first);
        set.add({value, entry.count, entry.first});
        found.values[side].push_back(value);
        found.difference.has_addresses[side] |= value.kind != CommonValue::Kind::number;
        if (!set.is_many())
            found.difference.looks.emplace(value, entry.value);
    }

    static SiteDifference compare(Found found)
    {
        SiteDifference difference = std::move(found.difference);
        std::array<std::vector<const ValueSet *>, 2> sets;
        for (size_t side = 0; side < 2; ++side)
            for (const std::optional<ValueSet> &set : found.sets[side])
            {
                sets[side].push_back(set ? &*set : nullptr);
                if (set)
                    difference.obstacles[side].clear();
            }
        if (difference.is_open)
            return difference;
        difference.values = compare_values(sets);
        for (std::vector<CommonValue> &values : found.values)
        {
            std::sort(values.begin(), values.end());
            values.erase(std::unique(values.begin(), values.end()), values.end());
        }
        for (size_t side = 0; side < 2; ++side)
        {
            const std::vector<CommonValue> &values = found.values[side],
                                           &others = found.values[1 - side];
            difference.distinct[side] = values.size();
            difference.alone[side] = size_t(std::count_if(
                values.begin(), values.end(), [&](const CommonValue &value)
                { return !std::binary_search(others.begin(), others.end(), value); }));
        }
        std::map<CommonValue, ObservedValue> looks;
        for (const ComparedValues::Value &value : difference.values.values)
        {
            const auto look = difference.looks.find(value.value);
            if (look != difference.looks.end())
                looks.insert(*look);
        }
        difference.looks = std::move(looks);
        return difference;
    }

    const NoteOrder &order_;
    Progress *const progress_;
    const std::vector<Site> &sites_;
    const std::shared_ptr<const Comparison> comparison_;
    std::vector<Found> found_;
};

// ---- Writing notes ----

constexpr const char *side_names[] = {"A", "B"};

// What both sides have, or the only one that has something.
std::string pair_text(const std::array<std::string, 2> &texts)
{
    for (size_t side = 0; side < 2; ++side)
        if (texts[side].empty())
            return std::string("only in ") + side_names[1 - side] + ": " + texts[1 - side];
    return std::string(side_names[0]) + ' ' + texts[0] + separator + side_names[1] + ' ' + texts[1];
}

// A percentage. Rounding does not make something certain that is not.
std::string share_text(uint64_t part, uint64_t whole)
{
    if (!part || part >= whole)
        return part ? "100%" : "0%";
    const uint64_t thousandths =
        std::clamp<uint64_t>(uint64_t(std::llround(double(part) * 1000 / double(whole))), 1, 999);
    return std::to_string(thousandths / 10) + '.' + std::to_string(thousandths % 10) + '%';
}

// How often something happened: a number, or the range of the recordings of a group.
std::string times_text(const SideCount &side)
{
    return side.least == side.most ? count_text(side.most)
                                   : count_text(side.least) + dash + count_text(side.most);
}
std::string times_text(const SideCount &side, const char *one, const char *several)
{
    return times_text(side) + ' ' + (side.most == 1 ? one : several);
}

bool is_only(Change change) { return change == Change::only_a || change == Change::only_b; }
bool is_clear(Change change)
{
    return change != Change::same && change != Change::varies && change != Change::shares;
}

class DifferenceWriter
{
  public:
    DifferenceWriter(const NoteOrder &order, const DifferenceFacts &facts, DatabaseReader &database)
        : order_(order), facts_(facts), database_(database), comparer_(database),
          base_(order.sides.sides[0].front().recording->mapping.database().base)
    {
    }

    std::vector<Note> write()
    {
        const FunctionText &text = *order_.text;
        // It tells about all others, but comes first.
        add(Note::Kind::entry, text.header, text.address);
        const Counts entries = count({{text.address, text.address}});
        const Change change = find_change(entries.sides);
        is_one_sided_ = is_only(change);
        for (const FunctionText::Line &line : text.lines)
            if (!line.code.empty())
                write_line(line);
        for (size_t number = 0; number < text.sites.size(); ++number)
            write_site(text.sites[number], facts_.sites[number]);
        write_entry(entries, change);
        std::stable_sort(notes_.begin(), notes_.end(), [](const Note &left, const Note &right)
                         { return left.line < right.line; });
        return std::move(notes_);
    }

  private:
    // How often code ran to its end.
    struct Counts
    {
        std::array<SideCount, 2> sides;
        // Whether other code than that of the database ran there.
        std::array<bool, 2> has_other = {false, false};

        bool is_empty() const { return !sides[0].most && !sides[1].most; }
    };

    Counts count(const std::vector<AddressRange> &ranges)
    {
        Counts counts;
        for (size_t side = 0; side < 2; ++side)
        {
            const std::vector<std::vector<CoveredCode>> &parts = facts_.coverage[side];
            for (size_t part = 0; part < parts.size(); ++part)
            {
                const ObservedCode code(parts[part], base_);
                Observation all;
                for (const AddressRange &range : ranges)
                    all.add(code.find(range, base_, comparer_));
                counts.has_other[side] |= !all.matching && all.different;
                if (all.highest)
                    counts.sides[side].add(uint32_t(part), {all.highest, 0, 0});
            }
            counts.sides[side].finish(parts.size());
        }
        return counts;
    }

    Note &add(Note::Kind kind, uint32_t line, uint64_t address)
    {
        Note &note = notes_.emplace_back();
        note.kind = kind;
        note.line = line;
        note.address = address;
        return note;
    }
    Note &add(const Site &site)
    {
        Note &note = add(kind_of(site), site.line, site.address);
        note.label = site.label;
        note.place = site.place;
        return note;
    }

    // Shows a text, unless the line or the function tells already that one side has nothing.
    void show(Note &note, std::string text, bool is_frequency = false)
    {
        if (is_one_sided_ || one_sided_.count(note.line))
            return;
        note.text = std::move(text);
        (is_frequency ? has_frequencies_ : has_other_) = true;
    }
    // Notices what is only told to those who point at the line.
    void notice(Change change)
    {
        has_frequencies_ |= change != Change::same && change != Change::varies;
        is_varied_ |= change == Change::varies;
    }

    void write_entry(const Counts &counts, Change change)
    {
        Note &note = notes_.front();
        std::vector<std::string> parts;
        std::array<std::string, 2> texts;
        for (size_t side = 0; side < 2; ++side)
            if (counts.sides[side].most)
                texts[side] = "entered " + times_text(counts.sides[side], "time", "times");
        if (counts.is_empty())
            parts = {counts.has_other[0] || counts.has_other[1] ? "other code ran here"
                                                                : "not observed"};
        else if (is_clear(change))
            // The second side does not say again what it counts.
            parts = {pair_text({texts[0], is_only(change)
                                              ? texts[1]
                                              : times_text(counts.sides[1], "time", "times")})};
        if (!counts.is_empty() && !is_one_sided_ && !has_other_)
        {
            if (has_frequencies_)
                parts.push_back("only frequencies differ");
            else if (!is_clear(change))
                parts.push_back(is_varied_ || change == Change::varies
                                    ? "no difference between the groups"
                                    : "no difference");
        }
        note.text = join_parts(parts, "; ");
        for (size_t side = 0; side < 2; ++side)
        {
            std::vector<std::string> titles;
            for (const SidesOrder::Part &part : order_.sides.sides[side])
                titles.push_back(part.title);
            note.details.push_back(std::string(side_names[side]) + ": " + join_parts(titles, ", "));
            note.details.push_back(
                "  " + (texts[side].empty() ? "not entered" : texts[side] + rate(side, counts)));
            if (!facts_.is_complete[side])
                note.details.push_back(
                    "  not everything that ran is recorded, so what is missing can have happened");
        }
    }

    // How often it happened for a number of instructions.
    std::string rate(size_t side, const Counts &counts) const
    {
        const uint64_t instructions = facts_.instructions[side];
        if (!instructions)
            return "";
        const uint64_t tenths =
            uint64_t(std::llround(double(counts.sides[side].count) * 1e7 / double(instructions)));
        return ", " + count_text(tenths / 10) + '.' + std::to_string(tenths % 10) +
               " per million instructions";
    }
    void add_counts(Note &note, const Counts &counts, const char *one, const char *several)
    {
        for (size_t side = 0; side < 2; ++side)
            note.details.push_back(std::string("  ") + side_names[side] + ": " +
                                   times_text(counts.sides[side], one, several) +
                                   (counts.sides[side].most ? rate(side, counts) : "") +
                                   (counts.has_other[side] ? ", other code ran here" : ""));
    }

    void write_line(const FunctionText::Line &line)
    {
        const Counts counts = count(line.code);
        const Change change = find_change(counts.sides);
        if (change == Change::same)
            return;
        Note &note = add(Note::Kind::executions, line.number, line.code.front().first);
        note.details = {"line at " + hexadecimal(line.code.front().first) + ':'};
        add_counts(note, counts, "execution", "executions");
        if (!is_only(change))
        {
            notice(change);
            return;
        }
        std::array<std::string, 2> texts;
        const size_t side = change == Change::only_b;
        texts[side] = times_text(counts.sides[side], "execution", "executions");
        show(note, pair_text(texts));
        one_sided_.insert(line.number);
    }

    void write_site(const Site &site, const SiteDifference &found)
    {
        if (site.kind == Site::Kind::call)
            write_call(site, found);
        else if (site.kind == Site::Kind::branch)
            write_branch(site, found);
        else
            write_value(site, found);
    }

    // Whether nothing more can be told about the values. Then the note has the reason.
    bool write_obstacles(const Site &site, const SiteDifference &found)
    {
        const std::array<std::string, 2> &obstacles = found.obstacles;
        if (obstacles[0].empty() && obstacles[1].empty())
            return false;
        Note &note = add(site);
        if (obstacles[0] == obstacles[1])
            note.details = {title_of(site) + ": " + obstacles[0]};
        else
            for (size_t side = 0; side < 2; ++side)
                if (!obstacles[side].empty())
                    note.details.push_back(title_of(site) + ": in " + side_names[side] + ", " +
                                           obstacles[side]);
        return true;
    }

    void write_branch(const Site &site, const SiteDifference &found)
    {
        if (write_obstacles(site, found))
            return;
        const ComparedValues &values = found.values;
        const CommonValue wanted{CommonValue::Kind::number, 0, 1};
        std::array<ComparedValues::Value::Count, 2> results;
        for (const ComparedValues::Value &value : values.values)
            if (value.value == wanted)
                results = value.sides;
        std::array<std::string, 2> texts;
        std::vector<std::string> details;
        for (size_t side = 0; side < 2; ++side)
        {
            const ComparedValues::Side &facts = values.sides[side];
            std::string line = std::string("  ") + side_names[side] + ": ";
            if (facts.known)
            {
                const std::string share = share_text(results[side].count, facts.known);
                texts[side] = share + " true";
                line += "true " + count_text(results[side].count) + " of " +
                        count_text(facts.known) + " times (" + share + ')';
            }
            else
                line += facts.unknown ? "" : "not reached";
            if (facts.unknown)
                line += (facts.known ? ", " : "") + count_text(facts.unknown, "time", "times") +
                        " it is unknown where the jump went";
            details.push_back(std::move(line));
        }
        if (!values.sides[0].known && !values.sides[1].known)
            return;
        Note &note = add(site);
        note.details = {title_of(site) + ':'};
        note.details.insert(note.details.end(), details.begin(), details.end());
        if (!values.is_known())
        {
            show_only(note, site, found, texts);
            return;
        }
        const ComparedValues::Value::Count &first = results[0], &second = results[1];
        if (!(first.least > second.most || second.least > first.most))
        {
            const bool is_same = first.least == second.most && first.most == second.least;
            notice(is_same ? Change::same : Change::varies);
        }
        else if (texts[0] == texts[1])
            notice(Change::shares);
        else
            show(note, pair_text(texts));
    }

    // Only one side has values. The other one may not know them.
    void show_only(Note &note, const Site &site, const SiteDifference &found,
                   const std::array<std::string, 2> &texts)
    {
        const size_t missing = found.values.sides[0].known ? 1 : 0;
        if (!found.values.sides[missing].unknown)
            show(note, labelled(site, pair_text(texts)));
    }

    void write_call(const Site &site, const SiteDifference &found)
    {
        const Counts counts = count({{site.address, site.address}});
        if (counts.is_empty())
            return;
        const Change change = find_change(counts.sides);
        const bool has_targets = site.is_indirect && found.values.is_known();
        const Change targets = has_targets ? change_of(found) : Change::same;
        std::array<std::string, 2> texts;
        for (size_t side = 0; side < 2; ++side)
        {
            if (!counts.sides[side].most)
                continue;
            std::vector<std::string> parts;
            if (is_clear(change))
                parts.push_back(times_text(counts.sides[side], "call", "calls"));
            if (is_clear(targets) || (is_only(change) && found.values.sides[side].known))
                parts.push_back(arrow + set_text(site, found, side));
            texts[side] = join_parts(parts, " ");
        }
        Note &note = add(site);
        note.details = {title_of(site) + ':'};
        add_counts(note, counts, "call", "calls");
        if (site.is_indirect)
        {
            for (size_t side = 0; side < 2; ++side)
                if (!found.obstacles[side].empty())
                    note.details.push_back(std::string("  ") + side_names[side] + ": " +
                                           found.obstacles[side]);
            add_values(note, site, found);
        }
        if (is_clear(change) || is_clear(targets))
            show(note, pair_text(texts), !is_clear(targets) && !is_only(change));
        notice(is_clear(change) ? Change::same : change);
        notice(is_clear(targets) ? Change::same : targets);
    }

    void write_value(const Site &site, const SiteDifference &found)
    {
        if (write_obstacles(site, found))
            return;
        if (found.is_open)
        {
            write_open(site, found);
            return;
        }
        const ComparedValues &values = found.values;
        const ComparedValues::Side &first = values.sides[0], &second = values.sides[1];
        if (!first.known && !second.known && !first.unknown && !second.unknown)
            return;
        const Change change = change_of(found);
        Note &note = add(site);
        note.details = {title_of(site) + ": " + describe(change)};
        for (size_t side = 0; side < 2; ++side)
            if (values.sides[side].unknown)
                note.details.push_back(std::string("  ") + side_names[side] + ": " +
                                       count_text(values.sides[side].unknown, "time", "times") +
                                       " it is unknown");
        add_values(note, site, found);
        if (!is_clear(change))
        {
            notice(change);
            return;
        }
        std::array<std::string, 2> texts;
        for (size_t side = 0; side < 2; ++side)
            if (values.sides[side].known)
                texts[side] = set_text(site, found, side);
        if (!values.is_known())
            show_only(note, site, found, texts);
        else if (texts[0] == texts[1])
            show(note, labelled(site, "A and B " + texts[0] + ", but not the same values"));
        else
            show(note, labelled(site, pair_text(texts)));
    }

    // As `find_change`, which cannot tell what differs when there are too many values.
    static Change change_of(const SiteDifference &found)
    {
        const ComparedValues &values = found.values;
        const Change change = find_change(values);
        const auto &[first, second] = values.sides;
        if (!values.is_known() || !(first.is_many || second.is_many) || change == Change::same)
            return change;
        if (found.alone[0] || found.alone[1])
            return !found.alone[0] ? Change::more : !found.alone[1] ? Change::less : Change::other;
        return first.parts > 1 || second.parts > 1 ? Change::varies : Change::shares;
    }

    static const char *describe(Change change)
    {
        switch (change)
        {
        case Change::same:
            return "the same on both sides";
        case Change::varies:
            return "it varies within a group";
        case Change::more:
            return "B has more values";
        case Change::less:
            return "B has fewer values";
        case Change::only_a:
            return "only A has a known value";
        case Change::only_b:
            return "only B has a known value";
        case Change::shares:
            return "the same values, but not equally often";
        default:
            return "other values";
        }
    }

    // For a value that is so often another one that nobody compares them.
    void write_open(const Site &site, const SiteDifference &found)
    {
        Note &note = add(site);
        note.details = {title_of(site) + ": more than " + count_text(usual_values) +
                        " different values, which are not compared"};
        std::array<std::string, 2> texts;
        for (size_t side = 0; side < 2; ++side)
            // Larger numbers can be addresses, whose range says nothing.
            if (found.ranges[side] && !(found.ranges[side]->highest >> 32))
                texts[side] = range_text(found.ranges[side], site.look);
        if (!texts[0].empty() && !texts[1].empty() && texts[0] != texts[1])
            show(note, labelled(site, pair_text(texts)));
    }

    std::string value_text(const Site &site, const SiteDifference &found, const CommonValue &value)
    {
        if (value.kind == CommonValue::Kind::memory)
            return site.kind == Site::Kind::call ? "code outside of modules" : "memory";
        const NumberLook look = site.kind == Site::Kind::call
                                    ? NumberLook{NumberLook::Kind::address, false}
                                    : site.look;
        const auto known = found.looks.find(value);
        const ObservedValue seen = known == found.looks.end() ? ObservedValue() : known->second;
        const CommonImages &images = facts_.comparison->places().images();
        std::optional<uint64_t> address;
        if (value.kind == CommonValue::Kind::place && images.program() == value.image)
            address = base_ + value.number;
        // As in other notes, a small number is only an address when its type says so.
        const bool is_address = look.kind == NumberLook::Kind::address || seen.number() >> 32;
        if (value.kind == CommonValue::Kind::number || address || !is_address)
            return trace::value_text(seen, address, look, database_);
        const std::string name = file_name(images.list()[value.image].module.path);
        return (name.empty() ? "image" : name) + '+' + hexadecimal(value.number);
    }

    // The values that a side has, such as "{0, 1}".
    std::string set_text(const Site &site, const SiteDifference &found, size_t side)
    {
        const ComparedValues::Side &facts = found.values.sides[side];
        std::vector<const ComparedValues::Value *> values;
        for (const ComparedValues::Value &value : found.values.values)
            if (value.sides[side].count)
                values.push_back(&value);
        std::vector<std::string> parts;
        if (facts.is_many || values.size() > listed_values)
        {
            const std::string range = found.has_addresses[side] || site.kind == Site::Kind::call
                                          ? ""
                                          : range_text(found.ranges[side], site.look);
            parts.push_back(range.empty() ? count_text(found.distinct[side]) + " different values"
                                          : range);
        }
        else
        {
            // In ascending order, as people read them.
            if (site.look.is_signed)
                std::stable_sort(values.begin(), values.end(),
                                 [&](const auto *one, const auto *other)
                                 { return signed_key(found, *one) < signed_key(found, *other); });
            for (const ComparedValues::Value *const value : values)
                parts.push_back(value_text(site, found, value->value));
        }
        if (facts.unknown)
            parts.push_back("?");
        const std::string text = join_parts(parts, ", ");
        return parts.size() == 1 ? text : '{' + text + '}';
    }

    static std::pair<CommonValue::Kind, int64_t> signed_key(const SiteDifference &found,
                                                            const ComparedValues::Value &value)
    {
        const auto look = found.looks.find(value.value);
        const bool is_number = value.value.kind == CommonValue::Kind::number;
        return {value.value.kind, is_number && look != found.looks.end()
                                      ? signed_number(look->second)
                                      : int64_t(value.value.number)};
    }

    // Those whose shares differ most come first.
    void add_values(Note &note, const Site &site, const SiteDifference &found)
    {
        const ComparedValues &values = found.values;
        const auto share = [&](const ComparedValues::Value &value, size_t side)
        {
            const uint64_t known = values.sides[side].known;
            return known ? double(value.sides[side].count) / double(known) : 0;
        };
        std::vector<const ComparedValues::Value *> order;
        for (const ComparedValues::Value &value : values.values)
            order.push_back(&value);
        std::stable_sort(order.begin(), order.end(),
                         [&](const auto *one, const auto *other)
                         {
                             return std::abs(share(*one, 0) - share(*one, 1)) >
                                    std::abs(share(*other, 0) - share(*other, 1));
                         });
        for (size_t at = 0; at < std::min(order.size(), detailed_values); ++at)
        {
            std::string line = "  " + value_text(site, found, order[at]->value) + ": ";
            for (size_t side = 0; side < 2; ++side)
            {
                const ComparedValues::Value::Count &count = order[at]->sides[side];
                line += (side ? ", " : "") + std::string(side_names[side]);
                if (values.sides[side].is_many)
                    line += " ?";
                else if (!count.count)
                    line += " never";
                else
                {
                    line += times + count_text(count.count) + " (" +
                            share_text(count.count, values.sides[side].known);
                    // Without the recording, an event of a group says nothing.
                    if (facts_.coverage[side].size() == 1)
                        line += ", first " + event_text(count.event);
                    line += ')';
                }
            }
            note.details.push_back(std::move(line));
        }
        if (order.size() > detailed_values)
            note.details.push_back(
                "  " + count_text(order.size() - detailed_values, "other value", "other values"));
        if (!values.sides[0].is_many && !values.sides[1].is_many)
            return;
        for (size_t side = 0; side < 2; ++side)
            note.details.push_back(
                std::string("  ") + side_names[side] + ": " +
                count_text(found.distinct[side], "different value", "different values") +
                (found.alone[side] ? ", " + count_text(found.alone[side]) + " of them only there"
                                   : ""));
    }

    const NoteOrder &order_;
    const DifferenceFacts &facts_;
    DatabaseReader &database_;
    CodeComparer comparer_;
    // Where the program is in the database.
    const uint64_t base_;
    std::vector<Note> notes_;
    // Whether only one side ran the function, and the lines that only one side ran.
    bool is_one_sided_ = false;
    std::set<uint32_t> one_sided_;
    // Whether other things differ than how often something happened, whether this differs, and
    // whether something varies within a group.
    bool has_other_ = false, has_frequencies_ = false, is_varied_ = false;
};
} // namespace

DifferenceFacts find_differences(const NoteOrder &order, Progress *progress)
{
    return DifferenceFinder(order, progress).find();
}

std::vector<Note> write_differences(const NoteOrder &order, const DifferenceFacts &facts,
                                    DatabaseReader &database)
{
    return DifferenceWriter(order, facts, database).write();
}
} // namespace chernobog::trace
