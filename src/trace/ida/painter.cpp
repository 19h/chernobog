#include "painter.hpp"
#include "../statements.hpp"
#include "database.hpp"
#include "../../common/warn_off.h"
#include <bytes.hpp>
#include <funcs.hpp>
#include <gdl.hpp>
#include <graph.hpp>
#include <hexrays.hpp>
#include <ida.hpp>
#include <lines.hpp>
#include <nalt.hpp>
#include "../../common/warn_on.h"
#include <algorithm>

namespace chernobog::trace::ida
{
namespace
{
// Names of the window with all functions. They depend on the version of IDA.
constexpr const char *function_windows[] = {"Functions", "Functions window"};
// Characters of the mark that a line has instead of a color.
constexpr int mark_width = 2;

uint64_t image_base() { return uint64_t(get_imagebase()); }

bgcolor_t convert(const Color &color, unsigned opacity)
{
    const uint32_t alpha = std::max(opacity * 255 / 100, 1U);
    return bgcolor_t(alpha << 24 | uint32_t(color.blue) << 16 | uint32_t(color.green) << 8 |
                     color.red);
}

void add_color(lines_rendering_output_t &out, const twinline_t *line, const Color &color,
               unsigned opacity, bool is_mark)
{
    const unsigned mark_opacity = std::min(opacity * 2, 90U);
    out.entries.push_back(
        is_mark ? new line_rendering_output_entry_t(line, 0, mark_width, 0,
                                                    convert(color, mark_opacity))
                : new line_rendering_output_entry_t(line, 0, convert(color, opacity)));
}

// What a line of pseudocode was made from.
struct PseudocodeLine
{
    std::vector<const cinsn_t *> statements, blocks;
    std::vector<ea_t> expressions;
};

PseudocodeLine read_line(const cfunc_t &function, const qstring &text)
{
    PseudocodeLine line;
    const char tag[] = {char(COLOR_ON), char(COLOR_ADDR), 0};
    for (const char *at = strstr(text.c_str(), tag); at != nullptr;
         at = strstr(at + COLOR_ADDR_SIZE, tag))
    {
        at += 2;
        if (strlen(at) < COLOR_ADDR_SIZE)
            break;
        const std::string digits(at, COLOR_ADDR_SIZE);
        ctree_anchor_t anchor;
        anchor.value = uval_t(strtoull(digits.c_str(), nullptr, 16));
        if (!anchor.is_valid_anchor() || !anchor.is_citem_anchor() || anchor.is_blkcmt_anchor() ||
            size_t(anchor.get_index()) >= function.treeitems.size())
            continue;
        const citem_t *item = function.treeitems[size_t(anchor.get_index())];
        if (item == nullptr)
            continue;
        if (item->is_expr())
        {
            if (item->ea != BADADDR)
                line.expressions.push_back(item->ea);
            continue;
        }
        std::vector<const cinsn_t *> &found = item->op == cit_block ? line.blocks : line.statements;
        const cinsn_t *statement = static_cast<const cinsn_t *>(item);
        if (std::find(found.begin(), found.end(), statement) == found.end())
            found.push_back(statement);
    }
    return line;
}

// The instructions of statements, and which of them say nothing.
class StatementRanges
{
  public:
    explicit StatementRanges(cfunc_t &function)
    {
        for (const auto &[statement, ranges] : function.get_boundaries())
        {
            numbers_[statement] = ranges_.size();
            std::vector<AddressRange> &list = ranges_.emplace_back();
            for (const range_t &range : ranges)
                if (!range.empty())
                    list.push_back({uint64_t(range.start_ea), uint64_t(range.end_ea) - 1});
        }
        is_copy_ = find_copies(ranges_);
    }
    // Null when nothing is known about it.
    const std::vector<AddressRange> *find(const cinsn_t *statement) const
    {
        const auto found = numbers_.find(statement);
        return found == numbers_.end() || ranges_[found->second].empty() ? nullptr
                                                                         : &ranges_[found->second];
    }
    bool is_copy(const cinsn_t *statement) const { return is_copy_[numbers_.at(statement)]; }

  private:
    std::unordered_map<const cinsn_t *, size_t> numbers_;
    std::vector<std::vector<AddressRange>> ranges_;
    std::vector<bool> is_copy_;
};

// The nodes of a graph of code in which the user has given a color to one of
// them, or null.
std::unique_ptr<qflow_chart_t> find_colored_nodes(const lines_rendering_input_t &lines)
{
    ea_t address = BADADDR;
    for (const section_lines_refs_t &section : lines.sections_lines)
        if (!section.empty() && section.front()->at != nullptr)
        {
            address = section.front()->at->toea();
            break;
        }
    func_t *function = get_func(address);
    if (function == nullptr)
        return nullptr;
    node_info_t information;
    for (size_t node = 0; node < lines.sections_lines.size(); ++node)
        if (get_node_info(&information, function->start_ea, int(node)) &&
            information.valid_bg_color())
            return std::make_unique<qflow_chart_t>("", function, BADADDR, BADADDR, FC_NOEXT);
    return nullptr;
}

bool has_color(const qflow_chart_t &nodes, const section_lines_refs_t &section)
{
    if (section.empty() || section.front()->at == nullptr)
        return false;
    const ea_t address = section.front()->at->toea();
    node_info_t information;
    for (int node = 0; node < nodes.size(); ++node)
        if (nodes.blocks[size_t(node)].contains(address))
            return get_node_info(&information, nodes.pfn->start_ea, node) &&
                   information.valid_bg_color();
    return false;
}
} // namespace

Painter::~Painter()
{
    if (is_listening_)
        listen(false);
}

bool Painter::can_paint() const { return overlay_.content && int64_t(get_dbctx_id()) == database_; }

void Painter::listen(bool is_wanted)
{
    is_listening_ = is_wanted;
    if (is_wanted)
    {
        hook_to_notification_point(HT_UI, on_ui, this);
        hook_to_notification_point(HT_IDB, on_database, this);
        for (const char *title : function_windows)
            enable_chooser_item_attrs(title, true);
        return;
    }
    // Others can use the attributes of the functions, too, so that they stay.
    unhook_from_notification_point(HT_UI, on_ui, this);
    unhook_from_notification_point(HT_IDB, on_database, this);
    functions_.clear();
}

void Painter::update()
{
    if (version_ == overlay_.version || !is_idaq())
        return;
    version_ = overlay_.version;
    functions_.clear();
    const bool is_wanted = overlay_.content != nullptr;
    if (is_wanted != is_listening_)
        listen(is_wanted);
    request_refresh(IWID_DISASM | IWID_PSEUDOCODE | IWID_FUNCS);
}

ssize_t idaapi Painter::on_database(void *painter, int, va_list)
{
    static_cast<Painter *>(painter)->functions_.clear();
    return 0;
}

ssize_t idaapi Painter::on_ui(void *data, int event, va_list arguments)
{
    Painter &painter = *static_cast<Painter *>(data);
    if (!painter.can_paint())
        return 0;
    if (event == ui_get_lines_rendering_info)
    {
        lines_rendering_output_t *out = va_arg(arguments, lines_rendering_output_t *);
        TWidget *widget = const_cast<TWidget *>(va_arg(arguments, const TWidget *));
        const lines_rendering_input_t *lines = va_arg(arguments, const lines_rendering_input_t *);
        painter.paint(*out, widget, *lines);
    }
    else if (event == ui_get_chooser_item_attrs)
    {
        const chooser_base_t *chooser = va_arg(arguments, const chooser_base_t *);
        const size_t row = va_arg(arguments, size_t);
        chooser_item_attrs_t *attributes = va_arg(arguments, chooser_item_attrs_t *);
        const bool is_functions =
            chooser->title != nullptr &&
            std::any_of(std::begin(function_windows), std::end(function_windows),
                        [&](const char *title) { return streq(chooser->title, title); });
        if (is_functions && painter.overlay_.look.functions)
            painter.paint_function(*attributes, chooser->get_ea(row));
    }
    else if (event == ui_widget_visible)
    {
        TWidget *widget = va_arg(arguments, TWidget *);
        qstring title;
        if (get_widget_type(widget) == BWN_FUNCS && get_widget_title(&title, widget))
            enable_chooser_item_attrs(title.c_str(), true);
    }
    return 0;
}

void Painter::paint(lines_rendering_output_t &out, TWidget *widget,
                    const lines_rendering_input_t &lines)
{
    const twidget_type_t type = get_widget_type(widget);
    CodeComparer comparer(reader_);
    if (type == BWN_DISASM && overlay_.look.disassembly)
    {
        std::unique_ptr<qflow_chart_t> nodes;
        if (get_view_renderer_type(widget) == TCCRT_GRAPH)
            nodes = find_colored_nodes(lines);
        for (const section_lines_refs_t &section : lines.sections_lines)
            paint_code(out, section, nodes && has_color(*nodes, section), comparer);
    }
    else if (type == BWN_PSEUDOCODE && overlay_.look.pseudocode)
    {
        // The window exists, so that there is a decompiler.
        static const bool has_decompiler = init_hexrays_plugin();
        const vdui_t *view = has_decompiler ? get_widget_vdui(widget) : nullptr;
        if (view != nullptr && view->cfunc != nullptr)
            for (const section_lines_refs_t &section : lines.sections_lines)
                paint_pseudocode(out, section, *view->cfunc, comparer);
    }
}

void Painter::paint_code(lines_rendering_output_t &out, const section_lines_refs_t &section,
                         bool is_node_colored, CodeComparer &comparer)
{
    const OverlayContent &content = *overlay_.content;
    const uint64_t base = image_base();
    for (const twinline_t *line : section)
    {
        // An address can have lines with names and comments, too.
        const ea_t address = line->at != nullptr ? line->at->toea() : BADADDR;
        if (!line->is_default || address == BADADDR || !is_mapped(address))
            continue;
        Observation here = content.find({address, address}, base, comparer);
        const uint64_t last = uint64_t(get_item_end(address)) - 1;
        if (!here.matching && last > address)
        {
            // Instructions that begin inside of this one are others.
            const Observation inside = content.find({address + 1, last}, base, comparer);
            here.different += inside.matching + inside.different;
        }
        if (!here.matching && !here.different && !is_code(get_flags(address)))
            continue;
        if (const std::optional<Color> color = color_of(here))
            add_color(out, line, *color, overlay_.look.opacity(),
                      is_node_colored || calc_bg_color(address) != DEFCOLOR);
    }
}

void Painter::paint_pseudocode(lines_rendering_output_t &out, const section_lines_refs_t &section,
                               cfunc_t &function, CodeComparer &comparer)
{
    const OverlayContent &content = *overlay_.content;
    const uint64_t base = image_base();
    const strvec_t &text = function.get_pseudocode();
    const StatementRanges ranges(function);
    for (const twinline_t *line : section)
    {
        if (line->at == nullptr)
            continue;
        const size_t number = static_cast<const simpleline_place_t *>(line->at)->n;
        if (number >= text.size())
            continue;
        const simpleline_t &shown = text[number];
        qstring visible;
        tag_remove(&visible, shown.line);
        if (std::all_of(visible.begin(), visible.end(),
                        [](char character) { return character == ' ' || character == '\0'; }))
            continue;
        const PseudocodeLine source = read_line(function, shown.line);
        // A statement knows all of its instructions. Jumps out of a loop only
        // have the address of the condition before them, which tells nothing.
        Observation all;
        bool has_address = false, has_own = false;
        const auto add_statement = [&](const cinsn_t *statement)
        {
            const std::vector<AddressRange> *list = ranges.find(statement);
            if (list == nullptr)
                return;
            has_address = true;
            has_own |= !ranges.is_copy(statement);
            for (const AddressRange &range : *list)
                all.add(content.find(range, base, comparer));
        };
        for (const cinsn_t *statement : source.statements)
            add_statement(statement);
        if (source.statements.empty())
        {
            // The continuation of a statement, or the start of a function.
            has_own = has_address = !source.expressions.empty();
            for (const ea_t address : source.expressions)
                all.add(content.find({address, address}, base, comparer));
            if (!has_address)
                for (const cinsn_t *block : source.blocks)
                    add_statement(block);
        }
        if (!has_address)
            continue;
        if (const std::optional<Color> color = color_of(all))
            add_color(out, line, *color, overlay_.look.opacity(),
                      !has_own || shown.bgcolor != DEFCOLOR);
    }
}

void Painter::paint_function(chooser_item_attrs_t &attributes, ea_t address)
{
    func_t *function = address != BADADDR ? get_func(address) : nullptr;
    if (function == nullptr || function->start_ea != address)
        return;
    auto known = functions_.find(address);
    if (known == functions_.end())
    {
        Observation all;
        CodeComparer comparer(reader_);
        for (const AddressRange &area : describe_function(function).areas)
            all.add(overlay_.content->find(area, image_base(), comparer));
        known = functions_.emplace(address, all).first;
    }
    const std::optional<Color> color = color_of(known->second);
    if (!color)
        return;
    // A list has no transparent colors.
    if (overlay_.look.background && function->color == DEFCOLOR && attributes.color == DEFCOLOR)
    {
        const Color seen = color->over(*overlay_.look.background, overlay_.look.opacity());
        attributes.color =
            bgcolor_t(uint32_t(seen.blue) << 16 | uint32_t(seen.green) << 8 | seen.red);
    }
    else if (known->second.matching)
        attributes.flags |= CHITEM_BOLD;
}
} // namespace chernobog::trace::ida
