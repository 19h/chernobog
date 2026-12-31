#pragma once
#include "comparison_report.hpp"
#include <algorithm>
#include <type_traits>

// What the tables of a comparison have in common. Only for comparison_report.cpp and
// comparison_value_report.cpp.
namespace chernobog::trace
{
constexpr const char *side_prefixes[] = {"a_", "b_"};

// `part` of `whole`, times a factor. Nothing when there is no whole.
Value describe_share(uint64_t part, uint64_t whole, uint64_t factor = 1);
inline double find_share(uint64_t part, uint64_t whole)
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
        {
            std::vector<std::pair<std::decay_t<decltype(weigh(rows.front()))>, size_t>> weights;
            weights.reserve(rows.size());
            for (size_t at = 0; at < rows.size(); ++at)
                weights.emplace_back(weigh(rows[at]), at);
            std::sort(weights.begin(), weights.end(),
                      [](const auto &one, const auto &other)
                      {
                          return one.first != other.first ? one.first > other.first
                                                          : one.second < other.second;
                      });
            std::vector<Row> sorted;
            sorted.reserve(rows.size());
            for (const auto &[weight, at] : weights)
                sorted.push_back(std::move(rows[at]));
            rows = std::move(sorted);
        }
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

    // Adds the names that `set_place` uses for the database, behind each "offset".
    std::vector<std::string> add_database(std::vector<std::string> names) const;
    // Names of the members that `set_counts` adds, and `more` for each side behind them.
    std::vector<std::string> columns(std::vector<std::string> before, const std::string &what,
                                     const std::vector<std::string> &more) const;
    // Adds "image", "name" and "offset", which are missing without a place. With mappings,
    // it adds where the database has it.
    void set_place(Value &row, const std::string &prefix,
                   const std::optional<CommonAddress> &address) const;
    // Whether the recordings have mappings.
    bool has_database() const { return comparison_.places().images().program().has_value(); }
    // An address of the database, or nothing.
    Value describe_database(const CommonAddress &address) const;
    // The file name of an image, or nothing.
    Value describe_name(uint32_t image) const;
    // Adds "change" and "certain".
    void set_change(Value &row, Change change, bool is_known = true) const
    {
        row.set("change", Value::text(name_of(change)));
        row.set("certain", Value::boolean(is_known && is_certain(change)));
    }

    // `add` adds the members that only this kind of row has for a side.
    template <class Add>
    void set_counts(Value &row, const std::string &what, Change change,
                    const std::array<SideCount, 2> &sides, Add add) const
    {
        set_change(row, change);
        for (size_t side = 0; side < 2; ++side)
        {
            const std::string prefix = side_prefixes[side];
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
        const double distance =
            find_share(one, instructions_[0]) - find_share(other, instructions_[1]);
        return distance < 0 ? -distance : distance;
    }

    bool is_group(size_t side) const { return comparison_.sides()[side].size() > 1; }

  private:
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

// Counts rows by their changes. Only some kinds of rows can have `Change::shares`.
template <class Rows, class Find>
Value count_changes(const Rows &rows, Find find, bool has_shares = false)
{
    std::array<uint64_t, size_t(Change::shares) + 1> counts = {};
    for (const auto &row : rows)
        ++counts[size_t(find(row))];
    Value result = Value::object();
    for (size_t change = 0; change < counts.size() - !has_shares; ++change)
    {
        std::string name = name_of(Change(change));
        std::replace(name.begin(), name.end(), '-', '_');
        result.set(name, Value::number(counts[change]));
    }
    return result;
}
// What the summary has about the tables of comparison_value_report.cpp.
Value count_values(const Comparison &comparison, const Prototypes &prototypes, Progress *progress);
Value count_memory(const Comparison &comparison, Progress *progress);
Value count_strings(const Comparison &comparison, Progress *progress);
Value count_consensus(const Comparison &comparison, const Prototypes &prototypes,
                      Progress *progress);
} // namespace chernobog::trace
