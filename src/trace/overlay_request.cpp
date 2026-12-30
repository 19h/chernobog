#include "overlay_request.hpp"
#include "overlay.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
constexpr unsigned least_opacity = 5, most_opacity = 95;
constexpr size_t most_stops = 16;

OverlayColors read_colors(const std::string &name)
{
    for (const OverlayColors colors :
         {OverlayColors::observed, OverlayColors::frequency, OverlayColors::first})
        if (name == name_of(colors))
            return colors;
    throw std::invalid_argument(
        "\"colors\" must be \"observed\", \"frequency\" or \"first\", but not \"" + name + "\"");
}

Palette read_palette(const std::vector<std::string> &texts)
{
    if (texts.size() == 1)
        if (std::optional<Palette> palette = Palette::find(texts.front()))
            return *palette;
    std::vector<Color> stops;
    for (const std::string &text : texts)
        if (const std::optional<Color> color = parse_color(text))
            stops.push_back(*color);
    if (stops.size() == texts.size() && stops.size() > 1 && stops.size() <= most_stops)
        return Palette("", std::move(stops));
    std::string names;
    for (const std::string &name : Palette::names())
        names += "\"" + name + "\", ";
    throw std::invalid_argument("\"palette\" must be " + names + "or a list of 2 to " +
                                std::to_string(most_stops) + " colors like \"#80c0ff\"");
}

void read_views(OverlayLook &look, const std::vector<std::string> &names)
{
    look.disassembly = look.pseudocode = look.functions = false;
    for (const std::string &name : names)
        if (name == "disassembly")
            look.disassembly = true;
        else if (name == "pseudocode")
            look.pseudocode = true;
        else if (name == "functions")
            look.functions = true;
        else
            throw std::invalid_argument("\"views\" can have \"disassembly\", \"pseudocode\" and "
                                        "\"functions\", but not \"" +
                                        name + "\"");
}

// What the options do not have stays as it is.
OverlayLook read_look(Options &options, OverlayLook look)
{
    if (const std::optional<std::string> colors = options.text("colors"))
        look.colors = read_colors(*colors);
    if (options.has("palette"))
        look.palette = read_palette(options.texts("palette"));
    if (const std::optional<uint64_t> opacity = options.number("opacity"))
    {
        if (*opacity && (*opacity < least_opacity || *opacity > most_opacity))
            throw std::invalid_argument(
                "\"opacity\" must be from " + std::to_string(least_opacity) + " to " +
                std::to_string(most_opacity) + ", or 0 for one that fits the background");
        look.chosen_opacity = *opacity ? std::optional(unsigned(*opacity)) : std::nullopt;
    }
    if (options.has("unobserved"))
        look.shows_unobserved = options.flag("unobserved");
    if (options.has("views"))
        read_views(look, options.texts("views"));
    if (const std::optional<std::string> background = options.text("background"))
    {
        look.background = parse_color(*background);
        if (!look.background)
            throw std::invalid_argument("\"background\" must be like \"#80c0ff\"");
    }
    return look;
}

void check_look(const OverlayLook &look, const OverlayContent &content)
{
    if (look.colors == OverlayColors::first && !content.order().has_first)
        throw std::invalid_argument("the colors \"first\" need a single wanted recording, because "
                                    "the events of several ones have no order");
}

std::shared_ptr<const OverlayContent>
find_content(const Context &context, const Overlay::Order &wanted, const OverlayLook &look)
{
    Question question;
    question.name = "coverage";
    question.recording = wanted.recording;
    Options options = wanted.coverage;
    CoverageOrder order =
        read_coverage({context.session, context.database, question, context.run}, options);
    options.finish();
    if (!order.parts.front().filter.is_program)
        throw std::invalid_argument("only the coverage of the program can be shown");
    order.has_first = order.wanted == 1;
    const uint64_t base = context.session.program().base;
    std::shared_ptr<const OverlayContent> content;
    context.run(
        [&](Progress *progress)
        {
            ProgramCoverage coverage = find_program_coverage(order, progress);
            content =
                std::make_shared<const OverlayContent>(std::move(order), std::move(coverage), base);
        });
    check_look(look, *content);
    return content;
}

Value describe_scale(const OverlayLook &look, const OverlayContent &content)
{
    std::vector<uint64_t> values;
    if (look.colors == OverlayColors::frequency)
    {
        // Round numbers, but not too many of them.
        constexpr unsigned most_steps = 6;
        unsigned digits = 0;
        for (uint64_t rest = content.highest(); rest >= 10; rest /= 10)
            ++digits;
        const unsigned step = digits / most_steps + 1;
        uint64_t value = 1;
        for (unsigned digit = 0; digit <= digits; ++digit, value *= 10)
            if (digit % step == 0 && value < content.highest())
                values.push_back(value);
        if (content.highest())
            values.push_back(content.highest());
    }
    else if (look.colors == OverlayColors::first && !content.firsts().empty())
    {
        constexpr size_t parts = 4;
        for (size_t part = 0; part <= parts; ++part)
            values.push_back(content.firsts()[(content.firsts().size() - 1) * part / parts]);
        values.erase(std::unique(values.begin(), values.end()), values.end());
    }
    Value scale = Value::list();
    for (const uint64_t value : values)
    {
        Value row = Value::object();
        row.set("value", Value::number(value));
        row.set("color", Value::text(scale_color(look, content, value).text()));
        scale.push(std::move(row));
    }
    return scale;
}

Value describe_stops(const Palette &palette)
{
    Value stops = Value::list();
    for (const Color &color : palette.stops())
        stops.push(Value::text(color.text()));
    return stops;
}

Value describe_look(const OverlayLook &look)
{
    Value views = Value::list(), palettes = Value::object();
    for (const auto &[name, is_shown] :
         {std::pair("disassembly", look.disassembly), std::pair("pseudocode", look.pseudocode),
          std::pair("functions", look.functions)})
        if (is_shown)
            views.push(Value::text(name));
    for (const std::string &name : Palette::names())
        palettes.set(name, describe_stops(*Palette::find(name)));
    Value result = Value::object();
    result.set("colors", Value::text(name_of(look.colors)));
    result.set("palette", describe_text(look.palette.name()));
    result.set("stops", describe_stops(look.palette));
    result.set("opacity", Value::number(look.opacity()));
    // Whether the background decides about it.
    result.set("automatic", Value::boolean(!look.chosen_opacity));
    result.set("unobserved", Value::boolean(look.shows_unobserved));
    result.set("views", std::move(views));
    result.set("palettes", std::move(palettes));
    return result;
}

Value describe_content(const Session &session, const OverlayContent &content)
{
    const ProgramCoverage &coverage = content.coverage();
    Value result = Value::object();
    result.set("addresses", Value::number(content.addresses()));
    result.set("executions", Value::number(content.executions()));
    result.set("retired", coverage.has_failures ? Value::number(content.completed()) : Value());
    describe_parts(result, session, content.order(), coverage);
    return result;
}

Value describe_overlay(const Session &session, const Overlay &overlay)
{
    Value problem, meaning = Value::object();
    if (!overlay.code.empty())
    {
        problem = Value::object();
        problem.set("code", Value::text(overlay.code));
        problem.set("message", Value::text(overlay.problem));
    }
    // The database can have code of all these kinds.
    for (const auto &[name, color] :
         {std::pair("observed", observed_color), std::pair("unobserved", unobserved_color),
          std::pair("attempted", attempted_color), std::pair("different", different_color)})
        meaning.set(name, Value::text(color.text()));
    const OverlayContent *content = overlay.content.get();
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("wanted", Value::boolean(overlay.order.has_value()));
    result.set("shown", Value::boolean(content != nullptr));
    result.set("problem", std::move(problem));
    result.set("look", describe_look(overlay.look));
    result.set("coverage", content ? describe_content(session, *content) : Value());
    result.set("scale", content ? describe_scale(overlay.look, *content) : Value());
    result.set("meaning", std::move(meaning));
    return result;
}

void change_version(Session &session)
{
    ++session.overlay().version;
    session.touch();
}
} // namespace

Value ask_overlay(const Context &context, Options &options)
{
    Session &session = context.session;
    Overlay &overlay = session.overlay();
    const uint64_t version = overlay.version;
    const bool is_off = options.flag("off");
    const std::optional<Options> coverage = options.object("coverage");
    const bool has_look = options.has("colors") || options.has("palette") ||
                          options.has("opacity") || options.has("unobserved") ||
                          options.has("views") || options.has("background");
    const OverlayLook look = read_look(options, overlay.look);
    options.finish();
    if (is_off && coverage)
        throw std::invalid_argument("\"off\" does not fit \"coverage\"");
    if (context.question.recording && !coverage)
        throw std::invalid_argument("a recording needs \"coverage\", which can be empty");
    // The answer is about what recordings have now.
    if (!is_off && !coverage)
        update_overlay(context);
    if (coverage)
    {
        // When this fails, everything stays as it was.
        const uint64_t selection = session.selection();
        const Overlay::Order order{context.question.recording, *coverage};
        std::shared_ptr<const OverlayContent> content = find_content(context, order, look);
        if (overlay.version != version)
            throw RequestError("cancelled", "something else was chosen meanwhile");
        overlay.order = order;
        overlay.content = std::move(content);
        overlay.selection = selection;
        overlay.code.clear();
        overlay.problem.clear();
    }
    else if (overlay.content && !is_off)
        check_look(look, *overlay.content);
    if (is_off)
    {
        overlay.order.reset();
        overlay.content.reset();
        overlay.code.clear();
        overlay.problem.clear();
    }
    if (has_look)
        overlay.look = look;
    if (is_off || coverage || has_look)
        change_version(session);
    return describe_overlay(session, overlay);
}

void update_overlay(const Context &context)
{
    Session &session = context.session;
    Overlay &overlay = session.overlay();
    if (!overlay.order || overlay.selection == session.selection() || overlay.is_updating)
        return;
    // Others can ask while this one waits.
    overlay.is_updating = true;
    const uint64_t selection = session.selection(), version = overlay.version;
    std::shared_ptr<const OverlayContent> content;
    Problem problem;
    try
    {
        content = find_content(context, *overlay.order, overlay.look);
    }
    catch (...)
    {
        problem = describe_failure();
    }
    overlay.is_updating = false;
    if (overlay.version != version)
        return;
    overlay.content = std::move(content);
    overlay.code = std::move(problem.code);
    overlay.problem = std::move(problem.message);
    overlay.selection = selection;
    change_version(session);
}
} // namespace chernobog::trace
