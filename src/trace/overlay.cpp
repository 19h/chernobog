#include "overlay.hpp"
#include <algorithm>
#include <cmath>

namespace chernobog::trace
{
OverlayContent::OverlayContent(CoverageOrder order, ProgramCoverage coverage, uint64_t base)
    : order_(std::move(order)), coverage_(std::move(coverage)), base_(base)
{
    for (const CoveredAddress &entry : join_code(coverage_.code))
    {
        ++addresses_;
        executions_ += entry.executions;
        const uint64_t completed = entry.executions - entry.failures;
        completed_ += completed;
        highest_ = std::max(highest_, completed);
        if (entry.first != Query::no_event)
            firsts_.push_back(entry.first);
    }
    std::sort(firsts_.begin(), firsts_.end());
}

unsigned OverlayLook::opacity() const
{
    // Bright text disappears before bright colors, which most palettes have.
    constexpr unsigned on_light = 40, on_dark = 25;
    if (chosen_opacity)
        return *chosen_opacity;
    return background && background->is_dark() ? on_dark : on_light;
}

const char *name_of(OverlayColors colors)
{
    switch (colors)
    {
    case OverlayColors::observed:
        return "observed";
    case OverlayColors::frequency:
        return "frequency";
    case OverlayColors::first:
        return "first";
    }
    return "";
}

Color scale_color(const OverlayLook &look, const OverlayContent &content, uint64_t value)
{
    double position = 0;
    if (look.colors == OverlayColors::frequency)
    {
        // Loops run many times more often than everything around them.
        if (value > 1 && content.highest() > 1)
            position = std::log(double(value)) / std::log(double(content.highest()));
    }
    else if (content.firsts().size() > 1)
    {
        const std::vector<uint64_t> &firsts = content.firsts();
        const auto place = std::lower_bound(firsts.begin(), firsts.end(), value);
        position = double(place - firsts.begin()) / double(firsts.size() - 1);
    }
    const double start =
        look.background ? look.palette.visible_from(*look.background, look.opacity()) : 0;
    return look.palette.at(start + (1 - start) * position);
}

std::optional<Color> find_color(const OverlayLook &look, const OverlayContent &content,
                                const Observation &observation)
{
    if (!observation.matching && observation.different)
        return different_color;
    const bool is_observed = look.colors == OverlayColors::observed;
    if (!observation.matching)
        return is_observed && look.shows_unobserved ? std::optional(unobserved_color)
                                                    : std::nullopt;
    if (observation.executions == observation.failures)
        return attempted_color;
    if (is_observed)
        return observed_color;
    const bool is_first = look.colors == OverlayColors::first;
    return scale_color(look, content, is_first ? observation.first : observation.highest);
}
} // namespace chernobog::trace
