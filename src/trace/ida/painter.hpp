#pragma once
#include "../overlay.hpp"
#include "../../common/warn_off.h"
#include <pro.h>
#include <kernwin.hpp>
#include "../../common/warn_on.h"
#include <unordered_map>

struct cfunc_t;

namespace chernobog::trace::ida
{
// Draws the overlay of a database over the windows of IDA. It only gives colors
// for what IDA is about to draw, and stores nothing in the database. Where the
// user has chosen a color, there is only a mark at the start of the line.
class Painter
{
  public:
    // The number of the database in IDA. The others must live longer.
    Painter(int64_t database, const Overlay &overlay, DatabaseReader &reader)
        : database_(database), overlay_(overlay), reader_(reader)
    {
    }
    ~Painter();
    Painter(const Painter &) = delete;
    Painter &operator=(const Painter &) = delete;

    // Draws the windows again when the overlay was changed.
    void update();

  private:
    static ssize_t idaapi on_ui(void *painter, int event, va_list arguments);
    static ssize_t idaapi on_database(void *painter, int event, va_list arguments);
    // Starts or stops to listen to IDA.
    void listen(bool is_wanted);
    bool can_paint() const;

    void paint(lines_rendering_output_t &out, TWidget *widget,
               const lines_rendering_input_t &lines);
    void paint_code(lines_rendering_output_t &out, const section_lines_refs_t &section,
                    bool is_node_colored, CodeComparer &comparer);
    void paint_pseudocode(lines_rendering_output_t &out, const section_lines_refs_t &section,
                          cfunc_t &function, CodeComparer &comparer);
    void paint_function(chooser_item_attrs_t &attributes, ea_t address);
    std::optional<Color> color_of(const Observation &observation) const
    {
        return find_color(overlay_.look, *overlay_.content, observation);
    }

    const int64_t database_;
    const Overlay &overlay_;
    DatabaseReader &reader_;
    bool is_listening_ = false;
    uint64_t version_ = 0;
    // By the start of the function, until something changes in the database.
    std::unordered_map<ea_t, Observation> functions_;
};
} // namespace chernobog::trace::ida
