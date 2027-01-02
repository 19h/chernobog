#pragma once
#include "symbolic/print/solver_text.hpp"
#include "symbolic_random.hpp"

#include <z3++.h>

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

// What the tests of texts for solvers have in common: they read a text with Z3, and give its
// symbols and functions the numbers of an execution.
namespace symbolic_tests
{
// An operation that only has a name, and what it was for some operands.
struct Called
{
    std::string name;
    std::vector<Number> of;
    Number value;
};

inline z3::expr make_number(z3::context &context, const Number &value)
{
    if (value.bits() == 1)
        return context.bool_val(!value.is_zero());
    const std::unique_ptr<bool[]> bits(new bool[value.bits()]);
    for (uint32_t at = 0; at < value.bits(); ++at)
        bits[at] = !extract(value, at, 1).is_zero();
    return context.bv_val(value.bits(), bits.get());
}
inline uint32_t bits_of(const z3::sort &sort) { return sort.is_bool() ? 1 : sort.bv_size(); }

// The name without the quotes that some need.
inline std::string plain(const std::string &name)
{
    return name[0] == '|' ? name.substr(1, name.size() - 2) : name;
}

// Gives the functions of a text, by their plain names, all values that somebody has asked for.
inline void give_operations(z3::model &model, const std::map<std::string, z3::func_decl> &functions,
                            const std::vector<Called> &all)
{
    z3::context &context = model.ctx();
    for (const auto &[name, function] : functions)
    {
        const std::string suffix = name.substr(name.find_last_of('@'));
        z3::func_decl declared = function;
        const z3::sort range = function.range();
        z3::expr other = make_number(context, Number(bits_of(range)));
        std::optional<z3::func_interp> values;
        if (function.arity() != 0)
            values.emplace(model.add_func_interp(declared, other));
        std::set<std::vector<uint64_t>> seen;
        for (const Called &each : all)
        {
            if (plain(to_symbol(each.name + suffix)) != name ||
                each.of.size() != function.arity() || each.value.bits() != bits_of(range))
                continue;
            z3::expr_vector of(context);
            std::vector<uint64_t> words;
            bool is_same = true;
            for (unsigned at = 0; at < function.arity(); ++at)
            {
                is_same &= each.of[at].bits() == bits_of(function.domain(at));
                for (uint32_t word = 0; word < (each.of[at].bits() + 63) / 64; ++word)
                    words.push_back(each.of[at].word(word));
                of.push_back(make_number(context, each.of[at]));
            }
            if (!is_same || !seen.insert(words).second)
                continue;
            z3::expr value = make_number(context, each.value);
            if (values)
                values->add_entry(of, value);
            else
                other = value;
        }
        if (!values)
            model.add_const_interp(declared, other);
    }
}
} // namespace symbolic_tests
