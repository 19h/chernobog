#pragma once
#include "comparison.hpp"
#include "report.hpp"

// Differences as results of queries, see report.hpp. Members that begin with "a_" or "b_"
// belong to one of the sides.
namespace chernobog::trace
{
// Which rows are wanted.
struct ComparisonOrder
{
    // Also those that do not differ.
    bool has_same = false;
    // The greatest differences first.
    bool is_ranked = false;
    // Neighbours that differ in the same way are one row. Only for code.
    bool has_ranges = false;
    // Only code in this image, and at these addresses of it. For a call, both of its ends
    // are looked at. Neither is possible for the path.
    std::optional<uint32_t> image;
    std::vector<AddressRange> addresses;
    // Position in the list of wanted rows, and how many of them.
    uint64_t from = 0;
    size_t limit = 0;
};
constexpr size_t default_differences = 100;

struct ComparisonRows
{
    // "next" is a position in the list.
    Table table;
    // How many are wanted.
    uint64_t count = 0;
};

// The images of both sides. The other tables name them by their "image".
Table describe_images(const Comparison &comparison);
// How often instructions ran. "rate" is for a million instructions of the side, and
// "certain" tells whether the recordings can prove the difference.
ComparisonRows describe_code(const Comparison &comparison, const ComparisonOrder &order,
                             Progress *progress = nullptr);
// Conditional jumps that both sides ran. "share" is that of the jumps that were taken.
ComparisonRows describe_branches(const Comparison &comparison, const ComparisonOrder &order,
                                 Progress *progress = nullptr);
// Which places were called. "share" is that among the calls of the same instruction.
ComparisonRows describe_calls(const Comparison &comparison, const ComparisonOrder &order,
                              Progress *progress = nullptr);
ComparisonRows describe_functions(const Comparison &comparison, const ComparisonOrder &order,
                                  Progress *progress = nullptr);
// The regions of the alignment, and threads without a counterpart.
ComparisonRows describe_path(const Comparison &comparison, const ComparisonOrder &order,
                             Progress *progress = nullptr);
// How many rows of each kind there are, and the first divergence. A part for which the
// recordings lack something has only "unavailable" with the reason.
Value describe_comparison(const Comparison &comparison, Progress *progress = nullptr);
// Adds "a" and "b" with the parts and the instructions of each side, and whether it has
// everything that ran.
void set_sides(Value &result, const Comparison &comparison, Progress *progress = nullptr);
} // namespace chernobog::trace
