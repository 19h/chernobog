#include "resolve.hpp"

namespace chernobog::symbolic
{
namespace
{
// For each term, on average.
constexpr size_t most_choices = 20000;
// Choices between states of memory in each other.
constexpr uint32_t most_depth = 100;

class Resolver
{
  public:
    explicit Resolver(Terms &terms) : t_(terms) {}

    std::vector<Term> resolve(const std::vector<Term> &all)
    {
        most_ = most_choices * all.size();
        // Operands come first.
        for (Term term : list_terms(all))
            if (term->bits != 0 && !term->of.empty())
            {
                const Term found = term->op == Op::load ? resolve_load(term) : resolve_one(term);
                if (found != term)
                    resolved_[term] = found;
            }
        std::vector<Term> result;
        for (Term each : all)
            result.push_back(find(each));
        return result;
    }

  private:
    Term find(Term term) const
    {
        const auto found = resolved_.find(term);
        return found == resolved_.end() ? term : found->second;
    }

    Term resolve_one(Term term)
    {
        std::vector<Term> of;
        for (Term operand : term->of)
            of.push_back(find(operand));
        return of == term->of ? term : t_.make(term->op, term->bits, std::move(of), term->value);
    }

    Term resolve_load(Term term)
    {
        const Term memory = term->of[0], address = find(term->of[1]);
        if (memory->op != Op::store && memory->op != Op::choose)
            return address == term->of[1] ? term : t_.load(memory, address, term->bits);
        std::vector<Term> bytes;
        for (uint32_t at = term->bits / 8u; at-- != 0;)
        {
            const Term byte = find_byte(memory, t_.add(address, at), 0);
            if (!byte)
                return term;
            bytes.push_back(byte);
        }
        return bytes.size() == 1 ? bytes[0] : t_.make(Op::join, term->bits, std::move(bytes));
    }

    // Nothing when there are too many choices.
    Term find_byte(Term memory, Term address, uint32_t depth)
    {
        if (const auto found = bytes_.find({memory, address}); found != bytes_.end())
            return found->second;
        std::vector<Term> stores;
        Term at = memory;
        for (; at->op == Op::store; at = at->of[0])
            stores.push_back(at);
        choices_ += stores.size() + 1;
        if (choices_ > most_ || depth > most_depth)
            return nullptr;
        Term byte;
        if (at->op == Op::choose)
        {
            const Term yes = find_byte(at->of[1], address, depth + 1);
            const Term no = yes ? find_byte(at->of[2], address, depth + 1) : nullptr;
            if (!no)
                return nullptr;
            byte = t_.choose(find(at->of[0]), yes, no);
        }
        else
            byte = t_.load(at, address, 8);
        // From the oldest to the last one.
        for (size_t number = stores.size(); number-- != 0;)
        {
            const Term value = find(stores[number]->of[2]);
            const Term distance = t_.subtract(address, find(stores[number]->of[1]));
            const uint32_t size = value->bits / 8u;
            Term own = t_.extract(value, 0, 8);
            for (uint32_t from = 1; from < size; ++from)
                own = t_.choose(t_.equal(distance, t_.number(distance->bits, from)),
                                t_.extract(value, from * 8, 8), own);
            byte = t_.choose(t_.below(distance, t_.number(distance->bits, size)), own, byte);
        }
        bytes_[{memory, address}] = byte;
        return byte;
    }

    Terms &t_;
    std::unordered_map<Term, Term> resolved_;
    std::map<std::pair<Term, Term>, Term> bytes_;
    size_t choices_ = 0, most_ = 0;
};
} // namespace

std::vector<Term> resolve_loads(Terms &terms, const std::vector<Term> &all)
{
    return Resolver(terms).resolve(all);
}
} // namespace chernobog::symbolic
