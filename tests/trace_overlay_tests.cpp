// Coverage as colors: palettes, statements of a decompiler, what is observed at
// addresses, and which color that has.
#include "trace/overlay.hpp"
#include "trace/statements.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <random>

using namespace chernobog::trace;

namespace
{
int failures = 0;

void check(bool condition, const std::string &description)
{
    if (condition)
        return;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
}

void check_text(const std::string &found, const std::string &wanted, const std::string &description)
{
    if (found == wanted)
        return;
    std::fprintf(stderr, "FAIL: %s\n  found  %s\n  wanted %s\n", description.c_str(), found.c_str(),
                 wanted.c_str());
    ++failures;
}

// How bright people see it, as WCAG defines it.
double brightness(const Color &color)
{
    const auto part = [](uint8_t value)
    {
        const double share = value / 255.0;
        return share <= 0.03928 ? share / 12.92 : std::pow((share + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * part(color.red) + 0.7152 * part(color.green) + 0.0722 * part(color.blue);
}

double contrast(const Color &first, const Color &second)
{
    const double one = brightness(first) + 0.05, other = brightness(second) + 0.05;
    return std::max(one, other) / std::min(one, other);
}

void test_colors()
{
    check_text(parse_color("#80C0ff")->text(), "#80c0ff", "a color as text");
    for (const char *wrong : {"", "#80c0f", "80c0ff0", "#80c0fg", "#80c0ff0", "red"})
        check(!parse_color(wrong), std::string("this is no color: ") + wrong);
    const Color white{255, 255, 255}, black;
    check_text(white.over(black, 0).text() + white.over(black, 100).text() +
                   white.over(black, 40).text(),
               "#000000#ffffff#666666", "a transparent color");
    const Palette own("", {{0, 0, 0}, {100, 0, 0}, {100, 200, 0}});
    check_text(own.at(0).text() + own.at(0.25).text() + own.at(0.5).text() + own.at(0.75).text() +
                   own.at(1).text() + own.at(7).text() + own.at(-1).text(),
               "#000000#320000#640000#646400#64c800#64c800#000000", "colors between two others");
    check(!Palette::find("rainbow"), "a palette that does not exist");

    const Color dark{0x2d, 0x2d, 0x2d};
    for (const std::string &name : Palette::names())
    {
        const Palette palette = *Palette::find(name);
        check(palette.name() == name, "the name of a palette");
        // Whoever sees no colors still sees the order.
        for (int step = 0; step < 100; ++step)
            check(brightness(palette.at(step / 100.0)) <=
                      brightness(palette.at((step + 1) / 100.0)) + 0.0005,
                  name + " gets brighter at " + std::to_string(step));
        for (const Color &background : {white, dark})
        {
            OverlayLook look;
            look.background = background;
            const double start = palette.visible_from(background, look.opacity());
            check(start < 0.5, name + " can be seen from " + std::to_string(start) + " on");
            const Color text = background == white ? black : Color{0xdd, 0xdd, 0xdd};
            const auto is_legible = [&](const Color &color)
            {
                const Color seen = color.over(background, look.opacity());
                check(contrast(seen, text) >= 4.5, name + " leaves text legible: " + color.text() +
                                                       " is seen as " + seen.text() + " behind " +
                                                       text.text());
            };
            for (int step = 0; step <= 20; ++step)
                is_legible(palette.at(start + (1 - start) * step / 20));
            for (const Color &color :
                 {observed_color, unobserved_color, attempted_color, different_color})
                is_legible(color);
        }
    }
}

void test_statements()
{
    const auto show = [](const std::vector<std::vector<AddressRange>> &statements)
    {
        std::string text;
        for (const bool is_copy : find_copies(statements))
            text += is_copy ? 'c' : '-';
        return text;
    };
    check_text(show({}), "", "no statements");
    check_text(show({{{0x10, 0x13}}, {{0x14, 0x17}}, {}}), "---", "separate statements");
    check_text(show({{{0x10, 0x13}}, {{0x10, 0x13}}}), "cc", "the same statement twice");
    // A load that was moved into a loop belongs to both.
    check_text(show({{{0x10, 0x12}}, {{0x10, 0x2f}, {0x34, 0x3b}}}), "--",
               "a statement that is a part of another one");
    check_text(show({{{0x10, 0x12}}, {{0x10, 0x2f}}, {{0x10, 0x11}}}), "c-c",
               "copies beside another statement");
    check_text(show({{{0x10, 0x13}, {0x20, 0x23}}, {{0x10, 0x13}}, {{0x20, 0x23}}}), "ccc",
               "copies of parts");
    check_text(show({{{0x10, 0x13}, {0x11, 0x15}}, {{~uint64_t(0) - 3, ~uint64_t(0)}}}), "--",
               "ranges that overlap, and the end of all addresses");

    // Compared with counting single addresses.
    std::mt19937 random(5);
    for (int round = 0; round < 300; ++round)
    {
        std::vector<std::vector<AddressRange>> statements(1 + random() % 6);
        for (std::vector<AddressRange> &ranges : statements)
            for (unsigned count = random() % 3; count--;)
            {
                const uint64_t first = random() % 24;
                ranges.push_back({first, first + random() % 6});
            }
        const auto has = [&](size_t statement, uint64_t address)
        {
            for (const AddressRange &range : statements[statement])
                if (range.first <= address && address <= range.last)
                    return true;
            return false;
        };
        std::vector<bool> has_own(statements.size());
        for (uint64_t address = 0; address < 32; ++address)
        {
            size_t owners = 0, last = 0;
            for (size_t statement = 0; statement < statements.size(); ++statement)
                if (has(statement, address))
                {
                    ++owners;
                    last = statement;
                }
            if (owners == 1)
                has_own[last] = true;
        }
        std::string wanted;
        for (size_t one = 0; one < statements.size(); ++one)
        {
            bool is_copy = false;
            for (size_t other = 0; other < statements.size(); ++other)
                for (uint64_t address = 0; address < 32; ++address)
                    is_copy |= one != other && !has_own[one] && !has_own[other] &&
                               has(one, address) && has(other, address);
            wanted += is_copy ? 'c' : '-';
        }
        check_text(show(statements), wanted, "round " + std::to_string(round));
    }
}

// A database whose bytes are the low bytes of their offsets.
class Bytes : public DatabaseReader
{
  public:
    uint64_t base = 0x1000;

    DatabaseCode read(uint64_t address, size_t size) override
    {
        DatabaseCode code;
        for (size_t at = 0; at < size; ++at)
            code.bytes.push_back(uint8_t(address + at - base));
        code.is_known.assign(size, true);
        code.is_fixed.assign(size, false);
        return code;
    }
    std::vector<DatabaseFunction> functions() override { return {}; }
};

// Instructions that are what the database shows, unless they are changed.
class Code
{
  public:
    std::vector<CoveredCode> entries;

    void add(uint64_t offset, size_t size, uint64_t executions, uint64_t failures = 0,
             uint64_t first = 0, bool is_changed = false)
    {
        Instruction &added = *instructions_.emplace_back(std::make_unique<Instruction>());
        for (size_t at = 0; at < size; ++at)
            added.bytes.push_back(uint8_t(offset + at + is_changed));
        added.form.bytes = added.bytes;
        CoveredCode &entry = entries.emplace_back();
        entry.address = 0x1000 + offset;
        entry.form = &added.form;
        entry.executions = executions;
        entry.failures = failures;
        entry.first = first;
    }

  private:
    struct Instruction
    {
        std::vector<uint8_t> bytes;
        rxt::Form form;
    };
    std::vector<std::unique_ptr<Instruction>> instructions_;
};

std::string show(const Observation &found)
{
    std::string text;
    for (const uint64_t number : {found.matching, found.different, found.bytes, found.executions,
                                  found.failures, found.highest})
        text += std::to_string(number) + ' ';
    return text + (found.first == Query::no_event ? "-" : std::to_string(found.first));
}

void test_observations()
{
    Bytes bytes;
    Code code;
    code.add(0, 4, 10, 0, 7);
    code.add(4, 2, 9, 1, 8);
    code.add(5, 4, 3, 0, 5);
    // Another instruction ran at the same address, too.
    code.add(12, 2, 100, 0, 1, true);
    code.add(12, 2, 5, 5, 20);
    code.add(16, 1, 50, 0, 2, true);
    const ObservedCode observed(code.entries, 0x1000);
    const auto find = [&](uint64_t first, uint64_t last)
    {
        CodeComparer comparer(bytes);
        return show(observed.find({bytes.base + first, bytes.base + last}, bytes.base, comparer));
    };
    check_text(find(0, 0), "1 0 1 10 0 10 7", "one address, of which only a part is wanted");
    check_text(find(0, 3), "1 0 4 10 0 10 7", "one instruction");
    check_text(find(1, 3), "0 0 0 0 0 0 -", "the inside of an instruction");
    check_text(find(0, 11), "3 0 9 22 1 10 5", "instructions that overlap");
    check_text(find(12, 13), "1 0 2 5 5 0 20", "only failures of what the database shows");
    check_text(find(16, 16), "0 1 0 0 0 0 -", "something else ran");
    check_text(find(0, 100), "4 1 11 27 6 10 5", "everything");
    const std::string before = find(0, 100);
    for (const uint64_t base : {0x7000000ULL, 0x400ULL})
    {
        bytes.base = base;
        check_text(find(0, 100), before, "a program that was moved");
    }
}

void test_scales()
{
    Bytes bytes;
    CodeComparer comparer(bytes);
    Code code;
    const std::vector<uint64_t> counts = {1, 10, 100, 1000, 10000};
    for (size_t at = 0; at < counts.size(); ++at)
        code.add(4 * at, 4, counts[at], 0, 1000 - 7 * at * at);
    code.add(40, 4, 6, 6, 3);
    code.add(44, 4, 6, 0, 4, true);
    ProgramCoverage coverage;
    coverage.code = code.entries;
    coverage.has_failures = true;
    CoverageOrder order;
    order.has_first = true;
    const OverlayContent content(order, coverage, 0x1000);
    check(content.addresses() == 7 && content.executions() == 11123 &&
              content.completed() == 11117 && content.highest() == 10000 &&
              content.firsts().front() == 3 && content.firsts().back() == 1000,
          "what is shown");
    OverlayLook look;
    look.palette = Palette("", {{0, 0, 0}, {200, 0, 0}});
    const auto color = [&](uint64_t first, uint64_t last)
    {
        const std::optional<Color> found = find_color(
            look, content, content.find({0x1000 + first, 0x1000 + last}, 0x1000, comparer));
        return found ? found->text() : "-";
    };
    const auto colors = [&]
    {
        std::string text;
        for (const uint64_t first : {0, 4, 8, 12, 16, 40, 44, 60})
            text += color(first, first + 3) + ' ';
        return text;
    };
    const std::string rest = attempted_color.text() + ' ' + different_color.text() + ' ';
    check_text(colors(), "#000000 #320000 #640000 #960000 #c80000 " + rest + "- ",
               "each power of ten has the same distance");
    check_text(color(0, 11), "#640000", "a line with several instructions");
    check_text(color(16, 47), "#c80000", "a line of which a part ran as something else");
    look.colors = OverlayColors::first;
    // The attempt and the other code came before them.
    check_text(colors(), "#c80000 #a70000 #850000 #640000 #430000 " + rest + "- ",
               "the order of the first executions");
    check_text(color(0, 7), "#a70000", "the first one of several");
    look.colors = OverlayColors::observed;
    std::string all;
    for (size_t at = 0; at < counts.size(); ++at)
        all += observed_color.text() + ' ';
    check_text(colors(), all + rest + unobserved_color.text() + ' ', "what was observed");
    look.shows_unobserved = false;
    check_text(color(60, 63), "-", "only what was observed");

    // On a dark background, black would look as if there was nothing.
    look.colors = OverlayColors::frequency;
    look.background = Color{0, 0, 0};
    check(parse_color(color(0, 3))->red >= 80, "the least color can be seen: " + color(0, 3));
    check_text(color(16, 19), "#c80000", "the greatest one stays");

    Code single;
    single.add(0, 4, 1, 0, 9);
    coverage.code = single.entries;
    const OverlayContent once(order, coverage, 0x1000);
    look.background.reset();
    for (const OverlayColors wanted : {OverlayColors::frequency, OverlayColors::first})
    {
        look.colors = wanted;
        const Observation found = once.find({0x1000, 0x1003}, 0x1000, comparer);
        check_text(find_color(look, once, found)->text(), "#000000", "a single execution");
    }
}
} // namespace

int main()
{
    test_colors();
    test_statements();
    test_observations();
    test_scales();
    if (failures)
        std::fprintf(stderr, "%d checks failed\n", failures);
    return failures ? 1 : 0;
}
