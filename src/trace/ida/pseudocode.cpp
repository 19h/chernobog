#include "pseudocode.hpp"
#include "../statements.hpp"
#include "../../common/warn_off.h"
#include <lines.hpp>
#include "../../common/warn_on.h"
#include <algorithm>
#include <cstring>

namespace chernobog::trace::ida
{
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
            line.expressions.push_back(static_cast<const cexpr_t *>(item));
            continue;
        }
        std::vector<const cinsn_t *> &found = item->op == cit_block ? line.blocks : line.statements;
        const cinsn_t *statement = static_cast<const cinsn_t *>(item);
        if (std::find(found.begin(), found.end(), statement) == found.end())
            found.push_back(statement);
    }
    return line;
}

std::string remove_tags(const qstring &text)
{
    qstring visible;
    tag_remove(&visible, text);
    return visible.c_str();
}

StatementRanges::StatementRanges(cfunc_t &function)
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

const std::vector<AddressRange> *StatementRanges::find(const cinsn_t *statement) const
{
    const auto found = numbers_.find(statement);
    return found == numbers_.end() || ranges_[found->second].empty() ? nullptr
                                                                     : &ranges_[found->second];
}
} // namespace chernobog::trace::ida
