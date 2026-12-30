#include "output.hpp"
#include <algorithm>
#include <chrono>
#include <cstdio>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

namespace chernobog::trace::cli
{
namespace
{
// Such as "write 0x7ffff000[4]=0x12", or without the contents when they are
// not known.
std::string plain_access(const Value &access)
{
    std::string text = access.find("kind")->plain() + ' ' + access.find("address")->plain() + '[' +
                       access.find("size")->plain() + ']';
    const Value *value = access.find("value");
    if (!value->is_missing())
        text += '=' + value->plain();
    return text;
}

std::string cell(const Value &row, const std::string &column, const char *missing)
{
    const Value *value = row.find(column);
    if (!value || value->is_missing())
        return missing;
    if (column != "accesses")
        return value->plain();
    std::string text;
    for (const Value &access : *value->items())
        text += (text.empty() ? "" : "; ") + plain_access(access);
    return text;
}

void append_csv(const std::string &text, std::string &out)
{
    if (text.find_first_of(",\"\r\n") == std::string::npos)
    {
        out += text;
        return;
    }
    out += '"';
    for (const char character : text)
    {
        if (character == '"')
            out += '"';
        out += character;
    }
    out += '"';
}

// A table shows only so many characters of a recorded text.
constexpr size_t most_characters = 100;

bool is_inside_character(char byte) { return (uint8_t(byte) & 0xc0) == 0x80; }

// The number of characters in UTF-8.
size_t width_of(const std::string &text)
{
    return text.size() - size_t(std::count_if(text.begin(), text.end(), is_inside_character));
}

// Something for one line of a terminal. Control characters, which can come from a
// recorded program, have no effect there.
std::string shown(const std::string &text, size_t limit)
{
    const char digits[] = "0123456789abcdef";
    std::string out;
    size_t count = 0;
    for (size_t at = 0; at < text.size(); ++at)
    {
        const uint8_t byte = uint8_t(text[at]);
        if (!is_inside_character(text[at]) && count++ == limit)
            return out + "...";
        // The controls behind ASCII have two bytes.
        const bool is_wide_control =
            byte == 0xc2 && at + 1 < text.size() && uint8_t(text[at + 1]) < 0xa0;
        const uint8_t code = is_wide_control ? uint8_t(text[++at]) : byte;
        if (byte == '\n' || byte == '\r' || byte == '\t')
            out += byte == '\n' ? "\\n" : byte == '\r' ? "\\r" : "\\t";
        else if (byte < 0x20 || byte == 0x7f || is_wide_control)
            out += {'\\', 'x', digits[code >> 4], digits[code & 15]};
        else
            out += text[at];
    }
    return out;
}

// Whether there is something to show.
bool has_content(const Value &value)
{
    const Value::List *items = value.items();
    return !value.is_missing() && !(items && items->empty());
}

// Aligned columns. Those for which no row has a value are left out.
std::string render_columns(const Table &table)
{
    std::vector<std::string> columns;
    for (const std::string &column : table.columns)
        if (table.rows.empty() ||
            std::any_of(table.rows.begin(), table.rows.end(),
                        [&](const Value &row) { return has_content(*row.find(column)); }))
            columns.push_back(column);
    std::vector<std::vector<std::string>> lines{columns};
    std::vector<size_t> widths(columns.size());
    for (const Value &row : table.rows)
    {
        std::vector<std::string> &line = lines.emplace_back();
        for (const std::string &column : columns)
            line.push_back(
                shown(cell(row, column, "-"), column == "text" ? most_characters : ~size_t(0)));
    }
    for (const std::vector<std::string> &line : lines)
        for (size_t at = 0; at < line.size(); ++at)
            widths[at] = std::max(widths[at], width_of(line[at]));
    std::string out;
    for (const std::vector<std::string> &line : lines)
    {
        size_t spaces = 0;
        for (size_t at = 0; at < line.size(); ++at)
        {
            if (!line[at].empty())
            {
                out.append(spaces, ' ');
                out += line[at];
                spaces = 0;
            }
            spaces += widths[at] - width_of(line[at]) + 2;
        }
        out += '\n';
    }
    return out;
}
} // namespace

std::string render_header(const std::vector<std::string> &columns, Format format)
{
    std::string out;
    if (format != Format::csv)
        return out;
    for (const std::string &column : columns)
        out += (out.empty() ? "" : ",") + column;
    return out + '\n';
}

void append_row(const std::vector<std::string> &columns, const Value &row, Format format,
                std::string &out)
{
    if (format != Format::csv)
    {
        row.append_json(out);
        out += '\n';
        return;
    }
    for (const std::string &column : columns)
    {
        append_csv(cell(row, column, ""), out);
        out += &column == &columns.back() ? '\n' : ',';
    }
}

std::string render(const Table &table, Format format)
{
    if (format == Format::json)
        return table.value().json() + '\n';
    if (format == Format::text)
        return render_columns(table);
    std::string out = render_header(table.columns, format);
    for (const Value &row : table.rows)
        append_row(table.columns, row, format, out);
    return out;
}

std::string render(const Value &object, Format format)
{
    if (format == Format::json)
        return object.json() + '\n';
    std::string out;
    for (const auto &member : *object.members())
    {
        const Value::List *items = member.second.items();
        if (!items || items->empty() || !items->front().members())
        {
            const bool is_empty = items && items->empty();
            out += member.first + ": " + (is_empty ? "none" : member.second.plain()) + '\n';
            continue;
        }
        out += member.first + ":\n";
        for (const Value &item : *items)
            out += "  " + item.plain() + '\n';
    }
    return out;
}

StatusLine::StatusLine(const Progress &progress) : progress_(progress)
{
#ifdef _WIN32
    const bool is_visible = _isatty(_fileno(stderr)) != 0;
#else
    const bool is_visible = isatty(STDERR_FILENO) != 0;
#endif
    if (is_visible)
        thread_ = std::thread([this] { run(); });
}

StatusLine::~StatusLine()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        has_ended_ = true;
    }
    ended_.notify_one();
    if (thread_.joinable())
        thread_.join();
}

void StatusLine::run()
{
    bool is_shown = false;
    std::unique_lock<std::mutex> lock(mutex_);
    // Nothing appears when the operation is fast.
    for (auto wait = std::chrono::milliseconds(1000);
         !ended_.wait_for(lock, wait, [this] { return has_ended_; });
         wait = std::chrono::milliseconds(200))
    {
        const uint64_t total = progress_.total();
        if (!total)
            continue;
        const uint64_t done = std::min(progress_.done(), total);
        std::fprintf(stderr, "\r%3u %%", unsigned(double(done) * 100 / double(total)));
        std::fflush(stderr);
        is_shown = true;
    }
    if (is_shown)
        std::fputs("\r     \r", stderr);
}
} // namespace chernobog::trace::cli
