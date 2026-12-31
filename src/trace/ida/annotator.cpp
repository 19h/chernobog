#include "annotator.hpp"
#include "function_reader.hpp"
#include "../../common/warn_off.h"
#include <funcs.hpp>
#include <ida.hpp>
#include <kernwin.hpp>
#include <lines.hpp>
#include "../../common/warn_on.h"
#include <algorithm>

namespace chernobog::trace::ida
{
namespace
{
// How long people wait for the text of a function because of its notes.
constexpr std::chrono::milliseconds patience(100);
// Between two looks at what is being read.
constexpr int interval = 50;
// Functions whose facts are kept.
constexpr size_t most_entries = 64;

// The function when the decompiler has written its text. Never decompiles.
cfuncptr_t find_text(func_t *function)
{
    const cfuncptr_t nothing(nullptr);
    if (function == nullptr || !has_cached_cfunc(function->start_ea))
        return nothing;
    const cfuncptr_t text = decompile(function, nullptr);
    return text && (text->statebits & CFS_TEXT) ? text : nothing;
}

// What the windows show, which the decompiler can have forgotten.
std::vector<cfuncptr_t> find_shown()
{
    std::vector<cfuncptr_t> shown;
    if (!is_idaq())
        return shown;
    std::string title = "Pseudocode-?";
    for (title.back() = 'A'; title.back() <= 'Z'; ++title.back())
    {
        TWidget *window = find_widget(title.c_str());
        const vdui_t *view = window == nullptr ? nullptr : get_widget_vdui(window);
        if (view != nullptr && view->cfunc != nullptr)
            shown.push_back(view->cfunc);
    }
    return shown;
}

void append(cfunc_t &function, uint32_t line, const std::string &note)
{
    if (line >= function.sv.size())
        return;
    qstring &text = function.sv[line].line;
    text.append("  " SCOLOR_ON SCOLOR_AUTOCMT "// ");
    text.append(note.c_str());
    text.append(SCOLOR_OFF SCOLOR_AUTOCMT);
}
} // namespace

void Annotator::Reading::start()
{
    job = std::async(std::launch::async, [this] { return find_facts(order, &progress); });
}

void Annotator::Reading::finish()
{
    try
    {
        facts = job.get();
    }
    catch (const std::exception &error)
    {
        problem = error.what();
    }
}

Annotator::~Annotator()
{
    if (timer_ != nullptr)
        unregister_timer(timer_);
    if (is_wanted_)
        remove_hexrays_callback(on_decompiler, this);
    for (auto &[function, entry] : entries_)
        release(entry);
}

void Annotator::update()
{
    const NoteSettings &settings = session_.notes();
    if (version_ == settings.version && selection_ == session_.selection())
        return;
    version_ = settings.version;
    selection_ = session_.selection();
    for (auto &[function, entry] : entries_)
        release(entry);
    entries_.clear();
    // Nothing in the texts remains of a recording that was detached.
    const Attachment *recording =
        settings.recording ? session_.find(settings.recording) : session_.active();
    const bool was_wanted = is_wanted_;
    is_wanted_ = settings.mode != NoteMode::off && recording != nullptr && init_hexrays_plugin();
    if (is_wanted_ && !was_wanted)
        install_hexrays_callback(on_decompiler, this);
    if (is_wanted_ || was_wanted)
        rewrite_all();
    if (!is_wanted_ && was_wanted)
        remove_hexrays_callback(on_decompiler, this);
}

void Annotator::rewrite_all()
{
    std::vector<cfuncptr_t> texts = find_shown();
    std::set<const cfunc_t *> known(texts.begin(), texts.end());
    for (size_t number = 0; number < get_func_qty(); ++number)
    {
        const cfuncptr_t text = find_text(getn_func(number));
        if (text != nullptr && known.insert(text).second)
            texts.push_back(text);
    }
    // Without notes this is fast, and tells what windows show.
    shown_.clear();
    is_quiet_ = true;
    for (const cfuncptr_t &text : texts)
        text->refresh_func_ctext();
    is_quiet_ = false;
    if (!is_wanted_)
        return;
    const std::set<const cfunc_t *> shown = std::move(shown_);
    for (const cfuncptr_t &text : texts)
        if (shown.count(text))
            text->refresh_func_ctext();
        else
            // The decompiler writes it when somebody needs it.
            text->statebits &= ~CFS_TEXT;
}

ssize_t idaapi Annotator::on_decompiler(void *data, hexrays_event_t event, va_list arguments)
{
    Annotator &annotator = *static_cast<Annotator *>(data);
    if (int64_t(get_dbctx_id()) != annotator.database_)
        return 0;
    if (event == hxe_func_printed)
    {
        cfunc_t *function = va_arg(arguments, cfunc_t *);
        if (function->maturity == CMAT_FINAL && !function->sv.empty())
            annotator.annotate(*function);
    }
    else if (event == hxe_refresh_pseudocode)
    {
        const vdui_t *view = va_arg(arguments, vdui_t *);
        if (annotator.is_quiet_)
            annotator.shown_.insert(view->cfunc);
    }
    else if (event == hxe_create_hint)
    {
        vdui_t *view = va_arg(arguments, vdui_t *);
        qstring *hint = va_arg(arguments, qstring *);
        int *important_lines = va_arg(arguments, int *);
        annotator.explain(*view, *hint, *important_lines);
    }
    return 0;
}

void Annotator::annotate(cfunc_t &function)
{
    const NoteSettings &settings = session_.notes();
    // `update` may not have seen a change yet.
    if (!is_wanted_ || is_quiet_ || version_ != settings.version ||
        selection_ != session_.selection())
        return;
    forget_old();
    Entry &entry = entries_[&function];
    entry.last_use = ++uses_;
    entry.notes.clear();
    const auto text = std::make_shared<const FunctionText>(read_function(function));
    NoteOrder order;
    try
    {
        order = read_note_order(session_, settings, text, reader_);
    }
    catch (const std::exception &error)
    {
        release(entry);
        append(function, text->header, std::string("no notes: ") + error.what());
        return;
    }
    std::shared_ptr<Reading> reading = find_reading(order);
    if (reading == nullptr)
    {
        reading = std::make_shared<Reading>();
        reading->order = std::move(order);
        reading->start();
    }
    if (reading != entry.reading)
        release(entry);
    entry.reading = reading;
    // Without windows nobody sees that the text is written again.
    if (reading->is_running() && (!is_idaq() || reading->is_ready(patience)))
        reading->finish();
    if (reading->is_running())
    {
        append(function, text->header, "reading the recording");
        if (timer_ == nullptr)
            timer_ = register_timer(interval, on_timer, this);
        return;
    }
    if (!reading->facts)
    {
        append(function, text->header, "no notes: " + reading->problem);
        return;
    }
    // Names can have changed since the last time.
    entry.notes = write_notes(reading->order, *reading->facts, reader_);
    for (const auto &[line, note] : join_notes(entry.notes, reading->order.mode))
        append(function, line, note);
}

std::shared_ptr<Annotator::Reading> Annotator::find_reading(const NoteOrder &order) const
{
    for (const auto &[function, entry] : entries_)
        if (entry.reading != nullptr && entry.reading->order.text->has_same_sites(*order.text) &&
            entry.reading->order.code == order.code)
            return entry.reading;
    return nullptr;
}

void Annotator::release(Entry &entry)
{
    if (entry.reading != nullptr && entry.reading.use_count() == 1 && entry.reading->is_running())
    {
        entry.reading->progress.cancel();
        stopped_.push_back(entry.reading);
    }
    entry.reading.reset();
}

void Annotator::forget_old()
{
    stopped_.erase(std::remove_if(stopped_.begin(), stopped_.end(),
                                  [](const std::shared_ptr<Reading> &reading)
                                  { return reading->is_ready(std::chrono::milliseconds(0)); }),
                   stopped_.end());
    while (entries_.size() >= most_entries)
    {
        const auto oldest = std::min_element(
            entries_.begin(), entries_.end(), [](const auto &left, const auto &right)
            { return left.second.last_use < right.second.last_use; });
        release(oldest->second);
        entries_.erase(oldest);
    }
}

void Annotator::collect()
{
    std::vector<cfuncptr_t> texts = find_shown();
    std::set<const Reading *> finished;
    std::set<const cfunc_t *> waiting;
    for (const auto &[function, entry] : entries_)
    {
        Reading *reading = entry.reading.get();
        if (reading == nullptr)
            continue;
        if (reading->is_running() && reading->is_ready(std::chrono::milliseconds(0)))
        {
            reading->finish();
            finished.insert(reading);
            texts.push_back(find_text(get_func(ea_t(reading->order.text->address))));
        }
        if (finished.count(reading))
            waiting.insert(function);
    }
    // This can start to read again.
    for (const cfuncptr_t &text : texts)
        if (text != nullptr && waiting.erase(text))
            text->refresh_func_ctext();
}

int idaapi Annotator::on_timer(void *data)
{
    Annotator &annotator = *static_cast<Annotator *>(data);
    // While another database is in front, the texts have to wait.
    if (int64_t(get_dbctx_id()) != annotator.database_)
        return interval;
    annotator.collect();
    if (std::any_of(annotator.entries_.begin(), annotator.entries_.end(), [](const auto &known)
                    { return known.second.reading && known.second.reading->is_running(); }))
        return interval;
    annotator.timer_ = nullptr;
    return -1;
}

void Annotator::explain(vdui_t &view, qstring &hint, int &important_lines) const
{
    if (view.cfunc == nullptr || !view.refresh_cpos(USE_MOUSE))
        return;
    const auto found = entries_.find(view.cfunc);
    if (found == entries_.end())
        return;
    for (const Note &note : found->second.notes)
        if (int(note.line) == view.cpos.lnnum)
            for (const std::string &line : note.details)
            {
                hint.append(line.c_str());
                hint.append('\n');
                ++important_lines;
            }
}
} // namespace chernobog::trace::ida
