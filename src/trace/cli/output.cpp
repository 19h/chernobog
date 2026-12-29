#include "output.hpp"
#include <algorithm>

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

std::string render_csv(const Table &table)
{
    std::string out;
    for (const std::string &column : table.columns)
        out += (out.empty() ? "" : ",") + column;
    out += '\n';
    for (const Value &row : table.rows)
        for (const std::string &column : table.columns)
        {
            append_csv(cell(row, column, ""), out);
            out += &column == &table.columns.back() ? '\n' : ',';
        }
    return out;
}

// Aligned columns. Those for which no row has a value are left out.
std::string render_columns(const Table &table)
{
    std::vector<std::string> columns;
    for (const std::string &column : table.columns)
        if (table.rows.empty() ||
            std::any_of(table.rows.begin(), table.rows.end(),
                        [&](const Value &row) { return !row.find(column)->is_missing(); }))
            columns.push_back(column);
    std::vector<std::vector<std::string>> lines{columns};
    std::vector<size_t> widths(columns.size());
    for (const Value &row : table.rows)
    {
        std::vector<std::string> &line = lines.emplace_back();
        for (const std::string &column : columns)
            line.push_back(cell(row, column, "-"));
    }
    for (const std::vector<std::string> &line : lines)
        for (size_t at = 0; at < line.size(); ++at)
            widths[at] = std::max(widths[at], line[at].size());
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
            spaces += widths[at] - line[at].size() + 2;
        }
        out += '\n';
    }
    return out;
}
} // namespace

std::string render(const Table &table, Format format)
{
    std::string out;
    switch (format)
    {
    case Format::json:
        return table.value().json() + '\n';
    case Format::jsonl:
        for (const Value &row : table.rows)
        {
            row.append_json(out);
            out += '\n';
        }
        return out;
    case Format::csv:
        return render_csv(table);
    default:
        return render_columns(table);
    }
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
} // namespace chernobog::trace::cli
