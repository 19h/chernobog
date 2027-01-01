#include "cases.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// A part of a term with up to this many values is tried as a whole. The index of a table can have
// more.
constexpr uint64_t few_values = 64;
// How many parts of one term are tried.
constexpr size_t most_parts = 4;
// How many terms are made again for one list, which depends on how many values it can have.
constexpr size_t least_work = 20000, most_work_each = 200, most_work = 400000;

class Lister
{
  public:
    Lister(Terms &terms, Ranges &ranges, size_t most)
        : t_(terms), ranges_(ranges), left_(most),
          most_work_(std::min(most_work, least_work + most * most_work_each))
    {
    }

    // Returns whether these are all values.
    bool list(Term term, std::vector<Case> &found)
    {
        if (is_constant(term))
        {
            found.push_back({term, t_.truth(true)});
            return left_-- != 0;
        }
        std::unordered_set<Term> seen;
        std::vector<Term> parts;
        find_parts(term, seen, parts);
        if (parts.size() > most_parts)
            parts.resize(most_parts);
        work_ += seen.size();
        const size_t left = left_;
        return std::any_of(parts.begin(), parts.end(),
                           [&](Term part)
                           {
                               left_ = left;
                               return work_ <= most_work_ && list_by(term, part, found);
                           });
    }

  private:
    // The values of the term for each value of a part.
    bool list_by(Term term, Term part, std::vector<Case> &found)
    {
        const Range range = ranges_.range_of(part);
        if (range.length >= left_)
            return false;
        const Function function(t_, term, {part});
        work_ += function.whole_size();
        Parts parts(t_, part, range);
        for (uint64_t at = 0; at <= range.length; ++at)
        {
            const uint64_t value = (range.start + at) & mask_of(part->bits);
            // Such as a number between those that a condition chooses.
            if (const Term is_here = t_.equal(part, t_.number(part->bits, value));
                is_here->op == Op::number && is_here->value == 0)
                continue;
            work_ += function.size() + 1;
            if (work_ > most_work_)
                return false;
            std::vector<Case> here;
            if (!list(function({t_.number(part->bits, value)}), here))
                return false;
            parts.add(value, here);
        }
        parts.finish(found);
        return true;
    }

    // The values of the part for which the term has each of its values.
    class Parts
    {
      public:
        Parts(Terms &terms, Term part, const Range &range) : t_(terms), part_(part), range_(range)
        {
        }

        void add(uint64_t value, const std::vector<Case> &cases)
        {
            for (const Case &each : cases)
            {
                const auto [found, is_new] = places_.emplace(each.value, all_.size());
                if (is_new)
                    all_.push_back({each.value, {}, {}});
                All &all = all_[found->second];
                if (cases.size() != 1)
                    all.others.push_back(
                        t_.bit_and(t_.equal(part_, number(value)), each.condition));
                else if (!all.runs.empty() && all.runs.back().last + 1 == count_)
                    all.runs.back() = {all.runs.back().first, count_, all.runs.back().from, value};
                else
                    all.runs.push_back({count_, count_, value, value});
            }
            ++count_;
        }

        void finish(std::vector<Case> &found)
        {
            for (All &all : all_)
            {
                std::vector<Term> conditions = std::move(all.others);
                for (const Run &run : all.runs)
                    conditions.push_back(describe(run));
                found.push_back({all.value, conditions.size() == 1
                                                ? conditions[0]
                                                : t_.make(Op::bit_or, 1, std::move(conditions))});
            }
        }

      private:
        // Values that follow each other, with their numbers among all that are possible.
        struct Run
        {
            uint64_t first = 0, last = 0, from = 0, to = 0;
        };
        struct All
        {
            Term value = nullptr;
            std::vector<Run> runs;
            std::vector<Term> others;
        };

        Term number(uint64_t value) { return t_.number(part_->bits, value); }
        Term describe(const Run &run)
        {
            const bool is_first = run.first == 0, is_last = run.last + 1 == count_;
            if (is_first && is_last)
                return t_.truth(true);
            if (run.first == run.last)
                return t_.equal(part_, number(run.from));
            if (is_first && !range_.wraps())
                return t_.below(part_, number(run.to + 1));
            if (is_last && !range_.wraps())
                return t_.bit_not(t_.below(part_, number(run.from)));
            return t_.below(t_.subtract(part_, number(run.from)), number(run.to - run.from + 1));
        }

        Terms &t_;
        Term part_;
        Range range_;
        uint64_t count_ = 0;
        std::vector<All> all_;
        std::unordered_map<Term, size_t> places_;
    };

    // The parts of the term with few values, first those that have others inside. For a table,
    // that is the index.
    void find_parts(Term term, std::unordered_set<Term> &seen, std::vector<Term> &found)
    {
        if (found.size() >= most_parts || is_constant(term) || !seen.insert(term).second)
            return;
        if (term->bits == 1)
        {
            found.push_back(term);
            return;
        }
        // What is inside of these has the same number of values.
        const bool is_wider = term->op == Op::zero_extend || term->op == Op::sign_extend;
        if (!is_wider && has_few(term, few_values))
            found.push_back(term);
        if (term->op == Op::choose)
            found.push_back(term->of[0]);
        else if (term->op == Op::load)
            find_index(term->of[1], seen, found);
        else
            for (Term operand : term->of)
                if (operand->bits != 0)
                    find_parts(operand, seen, found);
    }

    void find_index(Term address, std::unordered_set<Term> &seen, std::vector<Term> &found)
    {
        Sum sum(address->bits);
        sum.add(t_, address);
        // Only the memory of the program can be constant.
        if (std::none_of(sum.factors.begin(), sum.factors.end(), [](const auto &each)
                         { return each.first->op == Op::address && !each.second.is_zero(); }))
            return;
        for (const auto &[term, factor] : sum.factors)
        {
            if (term->op == Op::address || factor.is_zero())
                continue;
            find_parts(term, seen, found);
            Term index = term;
            while (index->op == Op::zero_extend || index->op == Op::sign_extend)
                index = index->of[0];
            if (!has_few(index, few_values) && has_few(index, left_))
                found.push_back(index);
        }
    }

    bool has_few(Term term, uint64_t most)
    {
        return term->bits != 0 && term->bits <= 64 && ranges_.range_of(term).length < most;
    }

    Terms &t_;
    Ranges &ranges_;
    size_t left_, work_ = 0;
    const size_t most_work_;
};
} // namespace

Function::Function(Terms &terms, Term root, std::vector<Term> parts)
    : t_(&terms), root_(root), parts_(std::move(parts))
{
    std::unordered_set<Term> depends(parts_.begin(), parts_.end());
    const std::vector<Term> all = list_terms({root});
    whole_size_ = all.size();
    // Operands come first.
    for (Term term : all)
        if (depends.count(term) == 0 &&
            std::any_of(term->of.begin(), term->of.end(),
                        [&](Term operand) { return depends.count(operand) != 0; }))
        {
            depends.insert(term);
            inner_.push_back(term);
        }
}

Term Function::operator()(const std::vector<Term> &by) const
{
    std::unordered_map<Term, Term> now;
    for (size_t at = 0; at < parts_.size(); ++at)
        now.emplace(parts_[at], by.at(at));
    const auto find = [&](Term term)
    {
        const auto found = now.find(term);
        return found == now.end() ? term : found->second;
    };
    for (Term term : inner_)
    {
        std::vector<Term> of;
        for (Term operand : term->of)
            of.push_back(find(operand));
        now[term] = t_->make(term->op, term->bits, std::move(of), term->value);
    }
    return find(root_);
}

bool is_constant(Term term)
{
    return term->op == Op::number || term->op == Op::address ||
           (term->op == Op::add && term->of.size() == 2 && term->of[0]->op == Op::address &&
            term->of[1]->op == Op::number);
}

std::vector<Case> list_cases(Terms &terms, Ranges &ranges, Term term, size_t most)
{
    std::vector<Case> found;
    if (!Lister(terms, ranges, most).list(term, found))
        found.clear();
    return found;
}
} // namespace chernobog::symbolic
