#include "bookmark_request.hpp"
#include "report_parts.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
using Bookmark = Workspace::Bookmark;
using Bookmarks = Workspace::Bookmarks;

constexpr const char *portable_format = "chernobog-bookmarks";
constexpr uint64_t portable_version = 1;

bool is_same(const Bookmark &first, const Bookmark &second)
{
    return std::tie(first.name, first.note, first.color, first.group) ==
           std::tie(second.name, second.note, second.color, second.group);
}

// "#rrggbb", or empty text for no colour.
std::string check_color(std::string color)
{
    const auto is_digit = [](char character)
    { return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f'); };
    for (char &character : color)
        if (character >= 'A' && character <= 'F')
            character = char(character - 'A' + 'a');
    if (!color.empty() && (color.size() != 7 || color[0] != '#' ||
                           !std::all_of(color.begin() + 1, color.end(), is_digit)))
        throw std::invalid_argument("\"color\" must be like \"#80c0ff\"");
    return color;
}

// Texts that are not there leave the bookmark as it is.
struct Texts
{
    std::optional<std::string> name, note, color, group;

    explicit Texts(Options &options)
        : name(options.text("name")), note(options.text("note")), color(options.text("color")),
          group(options.text("group"))
    {
        if (color)
            color = check_color(*color);
    }
    bool empty() const { return !name && !note && !color && !group; }
    void apply(Bookmark &bookmark) const
    {
        bookmark.name = name.value_or(bookmark.name);
        bookmark.note = note.value_or(bookmark.note);
        bookmark.color = color.value_or(bookmark.color);
        bookmark.group = group.value_or(bookmark.group);
    }
};

// Reads what `export_bookmarks` has made for the same recording.
Bookmarks read_portable(Options &portable, const LoadedRecording &recording)
{
    if (portable.text("format") != std::string(portable_format))
        throw std::invalid_argument("these are no exported bookmarks");
    if (portable.number("version") != portable_version)
        throw std::invalid_argument("another version has exported the bookmarks");
    if (portable.text("key") != recording.key)
        throw std::invalid_argument("the bookmarks belong to another recording");
    portable.number("instructions");
    Bookmarks bookmarks;
    for (Options &entry : portable.objects("bookmarks"))
    {
        const std::optional<uint64_t> event = entry.number("event"),
                                      address = entry.number("address");
        if (!event)
            throw std::invalid_argument("a bookmark has no \"event\"");
        check_event(recording.store(), *event);
        if (address && recording.store().execution(*event).form->address != *address)
            throw std::invalid_argument("event " + std::to_string(*event) +
                                        " has another address than its bookmark");
        Texts(entry).apply(bookmarks[*event]);
        entry.finish();
    }
    portable.finish();
    return bookmarks;
}

void set_texts(Value &row, const Bookmark &bookmark)
{
    row.set("name", Value::text(bookmark.name));
    row.set("note", Value::text(bookmark.note));
    row.set("color", describe_text(bookmark.color));
    row.set("group", Value::text(bookmark.group));
}

Value export_bookmarks(const Bookmarks &bookmarks, const LoadedRecording &recording)
{
    Value rows = Value::list();
    for (const auto &[event, bookmark] : bookmarks)
    {
        Value row = Value::object();
        row.set("event", Value::number(event));
        row.set("address", Value::address(recording.store().execution(event).form->address));
        set_texts(row, bookmark);
        rows.push(std::move(row));
    }
    Value portable = Value::object();
    portable.set("format", Value::text(portable_format));
    portable.set("version", Value::number(portable_version));
    portable.set("key", Value::text(recording.key));
    portable.set("instructions", Value::number(recording.store().events()));
    portable.set("bookmarks", std::move(rows));
    return portable;
}

Table describe_bookmarks(const Bookmarks &bookmarks, const LoadedRecording &recording,
                         Progress *progress)
{
    const Store &store = recording.store();
    SettingReader settings(store, progress);
    Table table;
    for (const auto &[event, bookmark] : bookmarks)
    {
        Progress::check(progress);
        const Execution execution = store.execution(event);
        const Setting setting = settings.setting(event);
        const std::optional<uint64_t> address = recording.mapping.find_address(execution, setting);
        Value row = Value::object();
        row.set("event", Value::number(event));
        row.set("lane", Value::number(execution.lane));
        row.set("context", describe_context(execution.context));
        set_address(row, store.history(), execution.form->address,
                    settings.image(execution, setting));
        row.set("database_address", address ? Value::address(*address) : Value());
        set_texts(row, bookmark);
        table.rows.push_back(std::move(row));
    }
    return table;
}
} // namespace

Value ask_bookmarks(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const std::vector<uint64_t> wanted = options.numbers("set"),
                                unwanted = options.numbers("remove");
    const std::optional<std::string> unwanted_group = options.text("remove_group");
    std::optional<Options> portable = options.object("import");
    const bool replaces = options.flag("replace"), exports = options.flag("export");
    const Texts texts(options);
    options.finish();
    if (!wanted.empty() + !unwanted.empty() + unwanted_group.has_value() + portable.has_value() > 1)
        throw std::invalid_argument("only one of \"set\", \"remove\", \"remove_group\" and "
                                    "\"import\" is possible");
    if (wanted.empty() && !texts.empty())
        throw std::invalid_argument("\"name\", \"note\", \"color\" and \"group\" need \"set\"");
    if (!portable && replaces)
        throw std::invalid_argument("\"replace\" needs \"import\"");
    for (const std::vector<uint64_t> *events : {&wanted, &unwanted})
        for (const uint64_t event : *events)
            check_event(loaded->store(), event);
    const Bookmarks imported = portable ? read_portable(*portable, *loaded) : Bookmarks();

    uint64_t changed = 0, kept = 0;
    const auto change = [&](Bookmarks &bookmarks)
    {
        const auto put = [&](uint64_t event, const Bookmark &bookmark)
        {
            const auto [place, is_new] = bookmarks.try_emplace(event, bookmark);
            changed += is_new || !is_same(place->second, bookmark);
            place->second = bookmark;
        };
        for (const uint64_t event : wanted)
        {
            const auto found = bookmarks.find(event);
            Bookmark bookmark = found == bookmarks.end() ? Bookmark() : found->second;
            texts.apply(bookmark);
            put(event, bookmark);
        }
        for (const auto &[event, bookmark] : imported)
        {
            const auto found = bookmarks.find(event);
            if (replaces || found == bookmarks.end())
                put(event, bookmark);
            else
                kept += !is_same(found->second, bookmark);
        }
        for (const uint64_t event : unwanted)
            changed += bookmarks.erase(event);
        for (auto bookmark = bookmarks.begin(); unwanted_group && bookmark != bookmarks.end();)
            if (bookmark->second.group == *unwanted_group)
            {
                bookmark = bookmarks.erase(bookmark);
                ++changed;
            }
            else
                ++bookmark;
    };
    if (!wanted.empty() || !unwanted.empty() || unwanted_group || portable)
        context.session.change_bookmarks(attachment.number, change);

    Bookmarks bookmarks = context.session.bookmarks(attachment.number);
    // Others can write to the file of the workspace.
    bookmarks.erase(bookmarks.lower_bound(loaded->store().events()), bookmarks.end());
    Value result = start_answer(attachment);
    result.set("changed", Value::number(changed));
    // Bookmarks that were not imported because their events have others.
    result.set("kept", Value::number(kept));
    Table table;
    context.run([&](Progress *progress)
                { table = describe_bookmarks(bookmarks, *loaded, progress); });
    if (exports)
        result.set("export", export_bookmarks(bookmarks, *loaded));
    return finish_answer(std::move(result), std::move(table));
}
} // namespace chernobog::trace
