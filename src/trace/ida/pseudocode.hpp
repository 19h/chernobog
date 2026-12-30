#pragma once
#include "../query.hpp"
#include "decompiler.hpp"
#include <unordered_map>
#include <vector>

namespace chernobog::trace::ida
{
// What a line of pseudocode was made from.
struct PseudocodeLine
{
    std::vector<const cinsn_t *> statements, blocks;
    std::vector<const cexpr_t *> expressions;
};
// `text` is a line with the tags of IDA.
PseudocodeLine read_line(const cfunc_t &function, const qstring &text);

// The visible part of a line.
std::string remove_tags(const qstring &text);

// The instructions of statements, and which of them say nothing.
class StatementRanges
{
  public:
    explicit StatementRanges(cfunc_t &function);

    // Null when nothing is known about it.
    const std::vector<AddressRange> *find(const cinsn_t *statement) const;
    // As `find_copies` tells. Only for statements that `find` knows.
    bool is_copy(const cinsn_t *statement) const { return is_copy_[numbers_.at(statement)]; }

  private:
    std::unordered_map<const cinsn_t *, size_t> numbers_;
    std::vector<std::vector<AddressRange>> ranges_;
    std::vector<bool> is_copy_;
};
} // namespace chernobog::trace::ida
