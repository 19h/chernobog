#include "colors.hpp"
#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
constexpr Color from_number(uint32_t number)
{
    return {uint8_t(number >> 16), uint8_t(number >> 8), uint8_t(number)};
}

uint8_t mix(uint8_t first, uint8_t second, double part)
{
    return uint8_t(std::lround(first + (double(second) - first) * part));
}

Color mix(const Color &first, const Color &second, double part)
{
    return {mix(first.red, second.red, part), mix(first.green, second.green, part),
            mix(first.blue, second.blue, part)};
}

struct NamedColors
{
    const char *name;
    std::vector<uint32_t> stops;
};

// The first three are those of matplotlib, which are in the public domain.
const std::vector<NamedColors> &named_colors()
{
    static const std::vector<NamedColors> all = {
        {"viridis",
         {0x440154, 0x482878, 0x3e4989, 0x31688e, 0x26828e, 0x1f9e89, 0x35b779, 0x6ece58, 0xb5de2b,
          0xfde725}},
        {"cividis",
         {0x00224e, 0x123570, 0x3b496c, 0x575d6d, 0x707173, 0x8a8678, 0xa59c74, 0xc3b369, 0xe1cc55,
          0xfee838}},
        {"plasma",
         {0x0d0887, 0x46039f, 0x7201a8, 0x9c179e, 0xbd3786, 0xd8576b, 0xed7953, 0xfb9f3a, 0xfdca26,
          0xf0f921}},
        {"grays", {0x404040, 0xf0f0f0}},
    };
    return all;
}
} // namespace

std::string Color::text() const
{
    constexpr const char *digits = "0123456789abcdef";
    std::string text = "#";
    for (const uint8_t part : {red, green, blue})
    {
        text += digits[part >> 4];
        text += digits[part & 15];
    }
    return text;
}

Color Color::over(const Color &below, unsigned opacity) const
{
    return mix(below, *this, std::min(opacity, 100U) / 100.0);
}

std::optional<Color> parse_color(const std::string &text)
{
    if (text.size() != 7 || text[0] != '#')
        return std::nullopt;
    uint32_t number = 0;
    for (size_t at = 1; at < text.size(); ++at)
    {
        const char digit = text[at];
        number <<= 4;
        if (digit >= '0' && digit <= '9')
            number |= uint32_t(digit - '0');
        else if (digit >= 'a' && digit <= 'f')
            number |= uint32_t(digit - 'a' + 10);
        else if (digit >= 'A' && digit <= 'F')
            number |= uint32_t(digit - 'A' + 10);
        else
            return std::nullopt;
    }
    return from_number(number);
}

Palette::Palette(std::string name, std::vector<Color> stops)
    : name_(std::move(name)), stops_(std::move(stops))
{
    if (stops_.size() < 2)
        throw std::invalid_argument("a palette needs more than one color");
}

std::vector<std::string> Palette::names()
{
    std::vector<std::string> names;
    for (const NamedColors &colors : named_colors())
        names.push_back(colors.name);
    return names;
}

std::optional<Palette> Palette::find(const std::string &name)
{
    for (const NamedColors &colors : named_colors())
        if (name == colors.name)
        {
            std::vector<Color> stops;
            for (const uint32_t number : colors.stops)
                stops.push_back(from_number(number));
            return Palette(name, std::move(stops));
        }
    return std::nullopt;
}

Color Palette::at(double position) const
{
    const double place = std::clamp(position, 0.0, 1.0) * double(stops_.size() - 1);
    const size_t stop = std::min(size_t(place), stops_.size() - 2);
    return mix(stops_[stop], stops_[stop + 1], place - double(stop));
}

double Palette::visible_from(const Color &background, unsigned opacity) const
{
    // Smaller differences are hard to see beside each other.
    constexpr int needed = 40;
    constexpr int steps = 20;
    for (int step = 0; step < steps; ++step)
    {
        const Color seen = at(double(step) / steps).over(background, opacity);
        const int difference = std::abs(int(seen.red) - background.red) +
                               std::abs(int(seen.green) - background.green) +
                               std::abs(int(seen.blue) - background.blue);
        if (difference >= needed)
            return double(step) / steps;
    }
    return 0;
}
} // namespace chernobog::trace
