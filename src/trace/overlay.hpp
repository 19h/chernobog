#pragma once
#include "colors.hpp"
#include "coverage_request.hpp"
#include "observation.hpp"

// Coverage as colors over the windows of a database. Nothing of it is stored,
// and the database keeps its own colors.
namespace chernobog::trace
{
// What a color stands for.
enum class OverlayColors : uint8_t
{
    // Whether something was observed.
    observed,
    // How often it completed.
    frequency,
    // When it was observed at first, compared with everything else.
    first
};

struct OverlayLook
{
    OverlayColors colors = OverlayColors::frequency;
    Palette palette = *Palette::find("viridis");
    // In percent, when the user has chosen one.
    std::optional<unsigned> chosen_opacity;
    // Whether code that was not observed has a color, too. Only for `observed`.
    bool shows_unobserved = true;
    // The windows that have colors.
    bool disassembly = true, pseudocode = true, functions = true;
    // What is behind the text. Lists need it, because their colors cannot be
    // transparent.
    std::optional<Color> background;

    // Without a choice, one that leaves text legible.
    unsigned opacity() const;
};

// The coverage that is shown.
class OverlayContent
{
  public:
    // The program started at `base` when the coverage was found.
    OverlayContent(CoverageOrder order, ProgramCoverage coverage, uint64_t base);

    const CoverageOrder &order() const { return order_; }
    const ProgramCoverage &coverage() const { return coverage_; }
    uint64_t addresses() const { return addresses_; }
    // All executions, or only the completed ones when `coverage` tells about
    // them.
    uint64_t executions() const { return executions_; }
    uint64_t completed() const { return completed_; }
    // The most completed executions of an address.
    uint64_t highest() const { return highest_; }
    // The first events of all addresses in their order.
    const std::vector<uint64_t> &firsts() const { return firsts_; }

    Observation find(const AddressRange &range, uint64_t base, CodeComparer &comparer) const
    {
        return ObservedCode(coverage_.code, base_).find(range, base, comparer);
    }

  private:
    // Keeps the recordings.
    CoverageOrder order_;
    ProgramCoverage coverage_;
    uint64_t base_;
    uint64_t addresses_ = 0, executions_ = 0, completed_ = 0, highest_ = 0;
    std::vector<uint64_t> firsts_;
};

// What a session shows, and why it does not.
struct Overlay
{
    struct Order
    {
        // As in a question.
        uint64_t recording = 0;
        Options coverage;
    };
    OverlayLook look;
    // Missing when nothing shall be shown.
    std::optional<Order> order;
    // Null when it cannot be shown now.
    std::shared_ptr<const OverlayContent> content;
    std::string code, problem;
    // `Session::selection` when the content was found.
    uint64_t selection = 0;
    // Grows when windows have to be drawn again.
    uint64_t version = 0;
    bool is_updating = false;
};

const char *name_of(OverlayColors colors);

// The colors with a meaning of their own.
constexpr Color observed_color{0x56, 0xb4, 0xe9}, unobserved_color{0xe6, 0x9f, 0x00},
    // Every execution failed, and what ran is not what the database shows.
    attempted_color{0xcc, 0x79, 0xa7}, different_color{0xd5, 0x5e, 0x00};
// The color for a number of executions or an event, depending on the look.
Color scale_color(const OverlayLook &look, const OverlayContent &content, uint64_t value);
// The color of addresses about which the content tells this, or nothing.
std::optional<Color> find_color(const OverlayLook &look, const OverlayContent &content,
                                const Observation &observation);
} // namespace chernobog::trace
