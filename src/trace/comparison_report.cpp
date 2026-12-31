#include "comparison_report.hpp"
#include "report_parts.hpp"
#include "wide.hpp"
#include <algorithm>
#include <cmath>

namespace chernobog::trace
{
namespace
{
constexpr const char *prefixes[] = {"a_", "b_"};

// `part` of `whole`, times a factor. Nothing when there is no whole.
Value describe_share(uint64_t part, uint64_t whole, uint64_t factor = 1)
{
    if (!whole)
        return Value();
    const Quotient share = divide(multiply(part, factor * 1000), whole);
    return Value::thousandths(share.quotient + (share.remainder >= whole - whole / 2));
}
double find_share(uint64_t part, uint64_t whole)
{
    return whole ? double(part) / double(whole) : 0;
}

// Chooses the rows of a list and puts them into their order.
class RowChooser
{
  public:
    explicit RowChooser(const ComparisonOrder &order) : order_(order) {}

    bool has(Change change) const
    {
        return order_.has_same || (change != Change::same && change != Change::varies);
    }
    bool has(const CommonAddress &address) const
    {
        if (order_.image && address.image != *order_.image)
            return false;
        return order_.addresses.empty() ||
               std::any_of(
                   order_.addresses.begin(), order_.addresses.end(), [&](const AddressRange &range)
                   { return range.first <= address.address && address.address <= range.last; });
    }

    // Describes the wanted part of some rows, which are pointers or numbers. `weigh` tells
    // how great the difference of one is.
    template <class Row, class Weigh, class Describe>
    ComparisonRows describe(std::vector<Row> rows, std::vector<std::string> columns, Weigh weigh,
                            Describe describe, Progress *progress) const
    {
        if (order_.is_ranked)
            std::stable_sort(rows.begin(), rows.end(), [&](const Row &one, const Row &other)
                             { return weigh(one) > weigh(other); });
        ComparisonRows result;
        result.count = rows.size();
        result.table.columns = std::move(columns);
        const size_t begin = size_t(std::min<uint64_t>(order_.from, rows.size()));
        const size_t end = begin + std::min(rows.size() - begin, order_.limit);
        for (size_t at = begin; at < end; ++at)
        {
            Progress::check(progress);
            result.table.rows.push_back(describe(rows[at]));
        }
        if (end < rows.size())
            result.table.next = Value::number(end);
        return result;
    }

  private:
    const ComparisonOrder &order_;
};

// Adds members that several kinds of rows have.
class RowWriter
{
  public:
    RowWriter(const Comparison &comparison, Progress *progress)
        : comparison_(comparison), instructions_(comparison.instructions(progress)),
          is_complete_(comparison.is_complete(progress))
    {
    }

    // Names of the members that `set_counts` adds, and `more` for each side behind them.
    std::vector<std::string> columns(std::vector<std::string> before, const std::string &what,
                                     const std::vector<std::string> &more) const
    {
        before.insert(before.end(), {"change", "certain"});
        for (size_t side = 0; side < 2; ++side)
        {
            std::vector<std::string> names = {what};
            if (is_group(side))
                names.insert(names.end(), {"parts", "least", "most"});
            names.insert(names.end(), more.begin(), more.end());
            if (is_group(side))
                names.push_back("part");
            names.insert(names.end(), {"event", "address"});
            for (const std::string &name : names)
                before.push_back(prefixes[side] + name);
        }
        return before;
    }

    void set_place(Value &row, const std::string &prefix, const CommonAddress &address) const
    {
        const bool is_inside = address.image != CommonPlace::outside;
        row.set(prefix + "image", is_inside ? Value::number(address.image) : Value());
        row.set(prefix + "name", is_inside ? describe_name(address.image) : Value());
        row.set(prefix + "offset", Value::address(address.address));
    }

    // `add` adds the members that only this kind of row has for a side.
    template <class Add>
    void set_counts(Value &row, const std::string &what, Change change,
                    const std::array<SideCount, 2> &sides, Add add) const
    {
        row.set("change", Value::text(name_of(change)));
        row.set("certain", Value::boolean(is_certain(change)));
        for (size_t side = 0; side < 2; ++side)
        {
            const std::string prefix = prefixes[side];
            const SideCount &count = sides[side];
            row.set(prefix + what, Value::number(count.count));
            if (is_group(side))
            {
                row.set(prefix + "parts", Value::number(count.parts));
                row.set(prefix + "least", Value::number(count.least));
                row.set(prefix + "most", Value::number(count.most));
            }
            add(prefix, side);
            if (is_group(side))
                row.set(prefix + "part", count.parts ? Value::number(count.part) : Value());
            row.set(prefix + "event", count.parts ? Value::number(count.event) : Value());
            row.set(prefix + "address", count.parts ? Value::address(count.address) : Value());
        }
    }

    // How often something happens in a million instructions of a side.
    Value describe_rate(size_t side, uint64_t count) const
    {
        return describe_share(count, instructions_[side], 1000000);
    }
    double difference(uint64_t one, uint64_t other) const
    {
        return std::abs(find_share(one, instructions_[0]) - find_share(other, instructions_[1]));
    }

    Value describe_name(uint32_t image) const
    {
        const std::string name = file_name(comparison_.places().images().list()[image].module.path);
        return name.empty() ? Value() : Value::text(name);
    }

  private:
    bool is_group(size_t side) const { return comparison_.sides()[side].size() > 1; }
    // What only one side has is certain when the other one has everything that ran.
    bool is_certain(Change change) const
    {
        return change == Change::only_a   ? is_complete_[1]
               : change == Change::only_b ? is_complete_[0]
                                          : is_complete_[0] && is_complete_[1];
    }

    const Comparison &comparison_;
    const std::array<uint64_t, 2> instructions_;
    const std::array<bool, 2> is_complete_;
};

Change find_change(const ComparedFunction &function)
{
    const Change change = trace::find_change(function.sides);
    // For groups, nothing tells how much their parts differ.
    const bool is_other = function.sides[0].parts == 1 && function.sides[1].parts == 1 &&
                          (function.totals[0].instructions != function.totals[1].instructions ||
                           function.totals[0].left != function.totals[1].left);
    return change == Change::same && is_other ? Change::other : change;
}

// Neighbours that differ in the same way.
struct CodeRange
{
    ComparedCode first;
    // The end is not included.
    uint64_t end = 0, instructions = 1;
};

bool has_equal_counts(const std::array<SideCount, 2> &one, const std::array<SideCount, 2> &other)
{
    const auto is_equal = [](const SideCount &first, const SideCount &second)
    {
        return first.count == second.count && first.least == second.least &&
               first.most == second.most && first.parts == second.parts;
    };
    return is_equal(one[0], other[0]) && is_equal(one[1], other[1]);
}

std::vector<CodeRange> find_ranges(const std::vector<const ComparedCode *> &rows,
                                   const CommonPlaces &places)
{
    std::vector<CodeRange> ranges;
    for (const ComparedCode *code : rows)
    {
        const uint64_t end = code->address.address + places.get(code->place).form->bytes.size();
        const auto is_next = [&](const CodeRange &last)
        {
            const Change change = find_change(last.first.sides);
            return last.end == code->address.address &&
                   last.first.address.image == code->address.image &&
                   change == find_change(code->sides) &&
                   (change == Change::only_a || change == Change::only_b ||
                    has_equal_counts(last.first.sides, code->sides));
        };
        if (ranges.empty() || !is_next(ranges.back()))
        {
            ranges.push_back({*code, end, 1});
            continue;
        }
        CodeRange &range = ranges.back();
        range.end = end;
        ++range.instructions;
        // The first event of all, and the most that ran.
        for (size_t side = 0; side < 2; ++side)
        {
            SideCount &sum = range.first.sides[side];
            const SideCount &count = code->sides[side];
            if (count.parts && count.part == sum.part && count.event < sum.event)
            {
                sum.event = count.event;
                sum.address = count.address;
            }
            if (count.count > sum.count)
            {
                sum.count = count.count;
                sum.least = count.least;
                sum.most = count.most;
                sum.parts = count.parts;
            }
        }
    }
    return ranges;
}

// A region of an alignment, or a strand without a counterpart.
struct PathRow
{
    // Position of the pair, or nothing.
    std::optional<size_t> pair;
    size_t region = 0;
    // The side and the position of a strand without a counterpart.
    size_t side = 0, strand = 0;
    uint64_t size = 0;
};

class PathWriter
{
  public:
    PathWriter(const Comparison &comparison, Progress *progress)
        : comparison_(comparison), alignment_(comparison.alignment(progress))
    {
        bool has_calls = true;
        for (size_t side = 0; side < 2; ++side)
            has_calls &= store(side).recording().config().has(rxt::Capability::transitions);
        for (size_t side = 0; has_calls && side < 2; ++side)
            calls_[side] = &store(side).invocations(progress);
    }

    static std::vector<std::string> columns()
    {
        std::vector<std::string> names = {"pair", "kind", "image", "name", "offset"};
        for (const char *const prefix : prefixes)
            for (const char *const name :
                 {"lane", "context", "last", "event", "address", "count", "call"})
                names.push_back(std::string(prefix) + name);
        return names;
    }

    Value describe(const PathRow &wanted) const
    {
        Value row = Value::object();
        if (!wanted.pair)
        {
            row.set("pair", Value());
            row.set("kind", Value::text("unpaired"));
            set_last(row, {});
            for (size_t side = 0; side < 2; ++side)
            {
                const Strand *const strand =
                    side == wanted.side ? &alignment_.unpaired[side][wanted.strand] : nullptr;
                set_side(row, side, strand, std::nullopt,
                         {0, strand ? strand->size() : uint64_t(0)});
            }
            return row;
        }
        const AlignedPair &pair = alignment_.pairs[*wanted.pair];
        const AlignedRegion &region = pair.regions[wanted.region];
        row.set("pair", Value::number(*wanted.pair));
        row.set("kind", Value::text(name_of(region.kind)));
        // The last instruction that both ran.
        const AlignedRegion *last = nullptr;
        for (size_t at = wanted.region; at-- > 0 && !last;)
            if (pair.regions[at].kind == AlignedRegion::Kind::same)
                last = &pair.regions[at];
        std::optional<CommonAddress> place;
        if (last)
        {
            const CommonPlaces &places = comparison_.places();
            const CommonPlace found = places.get(
                *StrandReader(places, pair.strands[0]).read(last->parts[0].end - 1).places);
            place = CommonAddress{found.image, found.address};
        }
        set_last(row, place);
        for (size_t side = 0; side < 2; ++side)
            set_side(row, side, &pair.strands[side],
                     last ? std::optional(last->parts[side].end - 1) : std::nullopt,
                     region.parts[side]);
        return row;
    }

  private:
    const Store &store(size_t side) const
    {
        return comparison_.store(comparison_.sides()[side].front());
    }

    void set_last(Value &row, const std::optional<CommonAddress> &place) const
    {
        if (place)
            RowWriter(comparison_, nullptr).set_place(row, "", *place);
        else
            for (const char *const name : {"image", "name", "offset"})
                row.set(name, Value());
    }

    void set_side(Value &row, size_t side, const Strand *strand,
                  const std::optional<uint64_t> &last, const AlignedRegion::Part &part) const
    {
        const std::string prefix = prefixes[side];
        row.set(prefix + "lane", strand ? Value::number(strand->lane) : Value());
        row.set(prefix + "context", strand ? describe_context(strand->context) : Value());
        row.set(prefix + "last",
                strand && last ? Value::number(strand->event_at(store(side), *last)) : Value());
        // Without instructions, it is where the other side has more.
        const std::optional<uint64_t> event =
            strand && part.begin < strand->size()
                ? std::optional(strand->event_at(store(side), part.begin))
                : std::nullopt;
        row.set(prefix + "event", describe_number(event));
        row.set(prefix + "address",
                event ? Value::address(store(side).execution(*event).form->address) : Value());
        row.set(prefix + "count", strand ? Value::number(part.size()) : Value());
        const uint64_t call = event && calls_[side] ? calls_[side]->at(*event) : 0;
        row.set(prefix + "call", call ? Value::number(call) : Value());
    }

    const Comparison &comparison_;
    const Alignment &alignment_;
    std::array<const Invocations *, 2> calls_ = {};
};

// Counts rows by their changes.
template <class Rows, class Find> Value count_changes(const Rows &rows, Find find)
{
    std::array<uint64_t, size_t(Change::other) + 1> counts = {};
    for (const auto &row : rows)
        ++counts[size_t(find(row))];
    Value result = Value::object();
    for (size_t change = 0; change < counts.size(); ++change)
    {
        std::string name = name_of(Change(change));
        std::replace(name.begin(), name.end(), '-', '_');
        result.set(name, Value::number(counts[change]));
    }
    return result;
}

Value count_path(const Comparison &comparison, Progress *progress)
{
    const Alignment &alignment = comparison.alignment(progress);
    uint64_t same = 0, differences = 0, interruptions = 0, unmatched = 0;
    bool is_limited = false;
    // Where side A diverges for the first time.
    std::optional<std::pair<uint64_t, PathRow>> first;
    for (size_t number = 0; number < alignment.pairs.size(); ++number)
    {
        const AlignedPair &pair = alignment.pairs[number];
        same += pair.same();
        is_limited |= pair.is_limited;
        for (const AlignedRegion &region : pair.regions)
        {
            const bool is_interruption = region.kind == AlignedRegion::Kind::interrupted;
            interruptions += is_interruption;
            differences += !is_interruption && region.kind != AlignedRegion::Kind::same;
            unmatched += region.kind == AlignedRegion::Kind::unmatched;
        }
        const auto divergence = pair.divergence();
        if (divergence == pair.regions.end())
            continue;
        const Strand &strand = pair.strands[0];
        const uint64_t position = std::min(divergence->parts[0].begin, strand.size() - 1);
        const uint64_t event =
            strand.event_at(comparison.store(comparison.sides()[0].front()), position);
        if (!first || event < first->first)
            first = {event, {number, size_t(divergence - pair.regions.begin()), 0, 0, 0}};
    }
    Value result = Value::object();
    result.set("pairs", Value::number(alignment.pairs.size()));
    result.set("unpaired_a", Value::number(alignment.unpaired[0].size()));
    result.set("unpaired_b", Value::number(alignment.unpaired[1].size()));
    result.set("same", Value::number(same));
    result.set("differences", Value::number(differences));
    result.set("unmatched", Value::number(unmatched));
    result.set("interruptions", Value::number(interruptions));
    result.set("limited", Value::boolean(is_limited));
    result.set("divergence",
               first ? PathWriter(comparison, progress).describe(first->second) : Value());
    return result;
}
} // namespace

Table describe_images(const Comparison &comparison)
{
    Table table;
    table.columns = {"image", "name", "path", "match", "program", "a", "b"};
    const std::vector<CommonImages::Image> &images = comparison.places().images().list();
    for (size_t number = 0; number < images.size(); ++number)
    {
        const CommonImages::Image &image = images[number];
        const std::string name = file_name(image.module.path);
        Value row = Value::object();
        row.set("image", Value::number(number));
        row.set("name", name.empty() ? Value() : Value::text(name));
        row.set("path", image.module.path.empty() ? Value() : Value::text(image.module.path));
        row.set("match", image.match == Match::none ? Value() : Value::text(name_of(image.match)));
        row.set("program", Value::boolean(image.is_program || image.module.is_program));
        for (size_t side = 0; side < 2; ++side)
        {
            const std::vector<ComparedPart> &parts = comparison.sides()[side];
            row.set(side ? "b" : "a", Value::boolean(std::any_of(
                                          parts.begin(), parts.end(), [&](const ComparedPart &part)
                                          { return image.is_present[part.recording]; })));
        }
        table.rows.push_back(std::move(row));
    }
    return table;
}

ComparisonRows describe_code(const Comparison &comparison, const ComparisonOrder &order,
                             Progress *progress)
{
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    const CommonPlaces &places = comparison.places();
    std::vector<const ComparedCode *> code;
    for (const ComparedCode &entry : comparison.code(progress))
        if (chooser.has(find_change(entry.sides)) && chooser.has(entry.address))
            code.push_back(&entry);
    const auto weigh = [&](const ComparedCode &entry)
    { return writer.difference(entry.sides[0].count, entry.sides[1].count); };
    const auto describe = [&](Value row, const ComparedCode &entry)
    {
        writer.set_counts(
            row, "executions", find_change(entry.sides), entry.sides,
            [&](const std::string &prefix, size_t side)
            { row.set(prefix + "rate", writer.describe_rate(side, entry.sides[side].count)); });
        return row;
    };
    if (order.has_ranges)
        return chooser.describe(
            find_ranges(code, places),
            writer.columns({"image", "name", "offset", "size", "instructions"}, "executions",
                           {"rate"}),
            [&](const CodeRange &range) { return weigh(range.first); },
            [&](const CodeRange &range)
            {
                Value row = Value::object();
                writer.set_place(row, "", range.first.address);
                row.set("size", Value::number(range.end - range.first.address.address));
                row.set("instructions", Value::number(range.instructions));
                return describe(std::move(row), range.first);
            },
            progress);
    return chooser.describe(
        std::move(code),
        writer.columns({"image", "name", "offset", "mode", "bytes"}, "executions", {"rate"}),
        [&](const ComparedCode *entry) { return weigh(*entry); },
        [&](const ComparedCode *entry)
        {
            const CommonPlace place = places.get(entry->place);
            const Store &store = places.store(place.recording);
            Value row = Value::object();
            writer.set_place(row, "", entry->address);
            set_code(row, store.recording().config().architecture.isa, *place.form);
            return describe(std::move(row), *entry);
        },
        progress);
}

ComparisonRows describe_branches(const Comparison &comparison, const ComparisonOrder &order,
                                 Progress *progress)
{
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    for (const std::vector<ComparedPart> &side : comparison.sides())
        for (const ComparedPart &part : side)
            if (!comparison.store(part).recording().config().has(rxt::Capability::transitions))
                throw UnavailableError(
                    "a recording does not tell which instructions follow each other");
    std::vector<const ComparedCode *> branches;
    for (const ComparedCode &entry : comparison.code(progress))
        if (entry.is_branch() && chooser.has(find_change(entry.outcomes)) &&
            chooser.has(entry.address))
            branches.push_back(&entry);
    return chooser.describe(
        std::move(branches),
        writer.columns({"image", "name", "offset"}, "executions", {"taken", "passed", "share"}),
        [](const ComparedCode *entry)
        { return std::abs(entry->outcomes[0].share() - entry->outcomes[1].share()); },
        [&](const ComparedCode *entry)
        {
            Value row = Value::object();
            writer.set_place(row, "", entry->address);
            writer.set_counts(
                row, "executions", find_change(entry->outcomes), entry->sides,
                [&](const std::string &prefix, size_t side)
                {
                    const ComparedCode::Outcomes &outcomes = entry->outcomes[side];
                    row.set(prefix + "taken", Value::number(outcomes.taken));
                    row.set(prefix + "passed", Value::number(outcomes.passed));
                    row.set(prefix + "share",
                            describe_share(outcomes.taken, outcomes.taken + outcomes.passed));
                });
            return row;
        },
        progress);
}

ComparisonRows describe_calls(const Comparison &comparison, const ComparisonOrder &order,
                              Progress *progress)
{
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    std::vector<const ComparedCall *> calls;
    for (const ComparedCall &call : comparison.calls(progress))
        if (chooser.has(find_change(call.sides)) &&
            (chooser.has(call.site) || chooser.has(call.target)))
            calls.push_back(&call);
    return chooser.describe(
        std::move(calls),
        writer.columns(
            {"image", "name", "offset", "target_image", "target_name", "target_offset", "indirect"},
            "calls", {"share"}),
        [&](const ComparedCall *call)
        { return writer.difference(call->sides[0].count, call->sides[1].count); },
        [&](const ComparedCall *call)
        {
            Value row = Value::object();
            writer.set_place(row, "", call->site);
            writer.set_place(row, "target_", call->target);
            row.set("indirect", Value::boolean(call->is_indirect));
            writer.set_counts(row, "calls", find_change(call->sides), call->sides,
                              [&](const std::string &prefix, size_t side)
                              {
                                  row.set(prefix + "share",
                                          describe_share(call->sides[side].count, call->all[side]));
                              });
            return row;
        },
        progress);
}

ComparisonRows describe_functions(const Comparison &comparison, const ComparisonOrder &order,
                                  Progress *progress)
{
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    std::vector<const ComparedFunction *> functions;
    for (const ComparedFunction &function : comparison.functions(progress))
        if (chooser.has(find_change(function)) && chooser.has(function.address))
            functions.push_back(&function);
    return chooser.describe(
        std::move(functions),
        writer.columns({"image", "name", "offset"}, "calls",
                       {"instructions", "rate", "left", "depth"}),
        [&](const ComparedFunction *function)
        {
            return writer.difference(function->totals[0].instructions,
                                     function->totals[1].instructions);
        },
        [&](const ComparedFunction *function)
        {
            Value row = Value::object();
            writer.set_place(row, "", function->address);
            writer.set_counts(
                row, "calls", find_change(*function), function->sides,
                [&](const std::string &prefix, size_t side)
                {
                    const ComparedFunction::Total &total = function->totals[side];
                    row.set(prefix + "instructions", Value::number(total.instructions));
                    row.set(prefix + "rate", writer.describe_rate(side, total.instructions));
                    row.set(prefix + "left", Value::number(total.left));
                    row.set(prefix + "depth", Value::number(total.depth));
                });
            return row;
        },
        progress);
}

ComparisonRows describe_path(const Comparison &comparison, const ComparisonOrder &order,
                             Progress *progress)
{
    const Alignment &alignment = comparison.alignment(progress);
    std::vector<PathRow> rows;
    for (size_t number = 0; number < alignment.pairs.size(); ++number)
        for (size_t at = 0; at < alignment.pairs[number].regions.size(); ++at)
        {
            const AlignedRegion &region = alignment.pairs[number].regions[at];
            if (order.has_same || (region.kind != AlignedRegion::Kind::same &&
                                   region.kind != AlignedRegion::Kind::interrupted))
                rows.push_back({number, at, 0, 0, region.parts[0].size() + region.parts[1].size()});
        }
    for (size_t side = 0; side < 2; ++side)
        for (size_t at = 0; at < alignment.unpaired[side].size(); ++at)
            rows.push_back({std::nullopt, 0, side, at, alignment.unpaired[side][at].size()});
    const PathWriter writer(comparison, progress);
    return RowChooser(order).describe(
        std::move(rows), PathWriter::columns(), [](const PathRow &row) { return row.size; },
        [&](const PathRow &row) { return writer.describe(row); }, progress);
}

void set_sides(Value &result, const Comparison &comparison, Progress *progress)
{
    for (size_t side = 0; side < 2; ++side)
    {
        Value facts = Value::object();
        facts.set("parts", Value::number(comparison.sides()[side].size()));
        facts.set("instructions", Value::number(comparison.instructions(progress)[side]));
        facts.set("complete", Value::boolean(comparison.is_complete(progress)[side]));
        result.set(side ? "b" : "a", std::move(facts));
    }
}

Value describe_comparison(const Comparison &comparison, Progress *progress)
{
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    set_sides(result, comparison, progress);
    const auto set = [&](const char *name, const auto &find)
    {
        try
        {
            result.set(name, find());
        }
        catch (const UnavailableError &error)
        {
            Value reason = Value::object();
            reason.set("unavailable", Value::text(error.what()));
            result.set(name, std::move(reason));
        }
    };
    const auto by_count = [](const auto &row) { return find_change(row.sides); };
    set("code", [&] { return count_changes(comparison.code(progress), by_count); });
    set("branches",
        [&]
        {
            std::vector<ComparedCode> branches;
            for (const ComparedCode &entry : comparison.code(progress))
                if (entry.is_branch())
                    branches.push_back(entry);
            return count_changes(branches, [](const ComparedCode &entry)
                                 { return find_change(entry.outcomes); });
        });
    set("calls", [&] { return count_changes(comparison.calls(progress), by_count); });
    set("functions",
        [&]
        {
            return count_changes(comparison.functions(progress),
                                 [](const ComparedFunction &entry) { return find_change(entry); });
        });
    set("path", [&] { return count_path(comparison, progress); });
    return result;
}
} // namespace chernobog::trace
