#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace chernobog::trace
{
struct Color
{
    uint8_t red = 0, green = 0, blue = 0;

    // Such as "#80c0ff".
    std::string text() const;
    // What can be seen when this color lies over another one. The opacity is in
    // percent.
    Color over(const Color &below, unsigned opacity) const;
    // Whether text over it has to be bright.
    bool is_dark() const { return 299 * red + 587 * green + 114 * blue < 128000; }
};
inline bool operator==(const Color &first, const Color &second)
{
    return first.red == second.red && first.green == second.green && first.blue == second.blue;
}
// Nothing for other text than "#rrggbb" with digits of either case.
std::optional<Color> parse_color(const std::string &text);

// Colors for numbers from 0 to 1. The brightness of those that have a name
// always changes in one direction, so that people who see fewer colors can tell
// them apart, too.
class Palette
{
  public:
    // The colors must be more than one. Those between them are mixed.
    Palette(std::string name, std::vector<Color> stops);
    static std::vector<std::string> names();
    static std::optional<Palette> find(const std::string &name);

    // Empty for the colors of the user.
    const std::string &name() const { return name_; }
    const std::vector<Color> &stops() const { return stops_; }
    Color at(double position) const;
    // From where on the colors differ from the background when they are over it.
    double visible_from(const Color &background, unsigned opacity) const;

  private:
    std::string name_;
    std::vector<Color> stops_;
};
} // namespace chernobog::trace
