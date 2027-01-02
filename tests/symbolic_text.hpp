#pragma once
#include "symbolic/print/find.hpp"
#include "symbolic/print/tidy.hpp"
#include "symbolic/print/variables.hpp"
#include "symbolic/print/writer.hpp"
#include "symbolic_runs.hpp"

#include <cctype>
#include <iterator>
#include <stdexcept>

// Reads the text of a function again and executes it. It knows the language from
// docs/specifications/symbolic/text.md, and nothing about how the text was written.
namespace symbolic_tests
{
struct Expression
{
    enum class Kind : uint8_t
    {
        number,
        variable,
        load,
        // `uN(x)` and `sN(x)`.
        cast,
        cast_signed,
        // `a ? b : c`.
        choice,
        binary,
        prefix,
        // With a name, such as `join(a, b)`.
        named,
        // `&name`.
        address
    };
    Kind kind = Kind::number;
    // 0 for a number without a size.
    uint32_t bits = 0;
    // The operation, or a name. For a load, the variable with its memory, or nothing.
    std::string name;
    Number value{Number::most_bits};
    std::vector<Expression> of;
    // The type of what it points at.
    uint32_t target = Type::none;
};

// One step of the function.
struct Action
{
    enum class Kind : uint8_t
    {
        // `to` get `values`, all at once.
        assign,
        // A variable holds all of memory.
        remember,
        // A function is called, or something comes from elsewhere.
        call,
        // Goes to `target` when the first value is false, or there is none.
        go,
        // `out register = value`.
        out,
        returns,
        stop,
        // The start of a block.
        nothing
    };
    Kind kind = Kind::stop;
    // Variables and places in memory.
    std::vector<Expression> to;
    std::vector<Expression> values;
    // Of a call: what other registers have, by their names.
    std::vector<std::pair<std::string, Expression>> others;
    // There can be more arguments.
    bool has_more = false;
    size_t target = 0;
    // What is called, or where the function goes in the end. The last one is an address.
    std::string name;
    std::optional<Expression> function;
    size_t line = 0;
    // Whether this tells how often the line is executed. For the first line of a block, that is
    // how often execution comes into the block. With `is_least`, it can be more often.
    bool is_counted = false, is_least = false;
};

class TextReader
{
  public:
    explicit TextReader(const std::string &text, uint32_t address_bits = 64, Names names = {})
        : text_(text), address_bits_(address_bits), names_(std::move(names))
    {
        for (const auto &[address, item] : names_.items)
            add_item(item, "m_", address);
        for (const auto &[distance, item] : names_.slots)
        {
            add_item(item, distance < 0 ? "local_" : "stack_",
                     distance < 0 ? uint64_t(0) - uint64_t(distance) : uint64_t(distance));
            items_.at(item.name).is_slot = true;
        }
        for (const auto &[name, known] : items_)
            check_points(name);
        read_header();
        while (!is_next("}"))
            read_statement();
        expect("}");
        skip_spaces();
        if (at_ != text_.size())
            fail("something after the end");
        for (const auto &[action, label] : open_labels_)
        {
            if (labels_.count(label) == 0)
                fail("no label " + label);
            actions[action].target = labels_.at(label);
        }
    }

    std::vector<Action> actions;
    // All variables with their sizes. Memory has 0.
    std::map<std::string, uint32_t> sizes;
    std::vector<std::string> parameters;

  private:
    [[noreturn]] void fail(const std::string &problem) const
    {
        const size_t line =
            1 + size_t(std::count(text_.begin(), text_.begin() + ptrdiff_t(at_), '\n'));
        throw std::runtime_error("line " + std::to_string(line) + ": " + problem);
    }

    // Characters.

    static bool is_letter(char one)
    {
        return std::isalnum(static_cast<unsigned char>(one)) || one == '_' || one == '.' ||
               one == '@' || one == '$';
    }
    void skip_spaces()
    {
        for (; at_ < text_.size(); ++at_)
            if (text_.compare(at_, 2, "//") == 0)
                at_ = std::min(text_.find('\n', at_), text_.size() - 1);
            else if (!std::isspace(static_cast<unsigned char>(text_[at_])))
                return;
    }
    std::string look_at_word()
    {
        skip_spaces();
        size_t end = at_;
        while (end < text_.size() && is_letter(text_[end]))
            ++end;
        return text_.substr(at_, end - at_);
    }
    std::string read_word()
    {
        const std::string word = look_at_word();
        if (word.empty())
            fail("a name is missing");
        at_ += word.size();
        return word;
    }
    // Without a space in front of it.
    bool is_here(const std::string &symbol) const
    {
        return text_.compare(at_, symbol.size(), symbol) == 0;
    }
    bool is_next(const std::string &symbol)
    {
        skip_spaces();
        return is_here(symbol);
    }
    bool take(const std::string &symbol)
    {
        if (!is_next(symbol))
            return false;
        at_ += symbol.size();
        return true;
    }
    bool take_word(const std::string &word)
    {
        if (look_at_word() != word)
            return false;
        at_ += word.size();
        return true;
    }
    void expect(const std::string &symbol)
    {
        if (!take(symbol))
            fail("instead of '" + text_.substr(at_, 20) + "', '" + symbol + "' is expected");
    }
    // Places with a name.

    struct Known
    {
        Expression address;
        uint32_t type = Type::none;
        // In bytes.
        uint64_t size = 0;
        // In the frame.
        bool is_slot = false;
    };

    void add_item(const Names::Item &item, const char *kind, uint64_t number)
    {
        char name[32];
        std::snprintf(name, sizeof name, "%s%llx", kind, static_cast<unsigned long long>(number));
        Known &known = items_[item.name];
        if (known.address.bits != 0)
            throw std::runtime_error("two things have the name " + item.name);
        known.address.kind = Expression::Kind::address;
        known.address.name = name;
        known.address.bits = address_bits_;
        known.type = item.type;
        known.size = item.size;
    }

    const Type &type_at(uint32_t type) const
    {
        const Type *const found = names_.find_type(type);
        if (!found)
            fail("nobody knows what this is");
        return *found;
    }
    // A number or a structure, and not an array of them.
    uint32_t enter_arrays(uint32_t type) const
    {
        const Type *found = names_.find_type(type);
        for (; found && found->kind == Type::Kind::array; found = names_.find_type(type))
            type = found->of;
        // Functions have no elements.
        return found && found->size != 0 ? type : Type::none;
    }

    // What is at the start of it with this size.
    const Type *find_number(uint32_t type, uint64_t size) const
    {
        const Type *const here = names_.find_type(enter_arrays(type));
        if (!here || here->kind != Type::Kind::structure)
            return here && here->size == size ? here : nullptr;
        for (const Type::Field &field : here->fields)
            if (field.distance == 0)
                if (const Type *const found = find_number(field.type, size))
                    return found;
        return nullptr;
    }

    Expression make_binary(const char *operation, Expression left, Expression right) const
    {
        Expression result;
        result.kind = Expression::Kind::binary;
        result.name = operation;
        result.bits = address_bits_;
        result.of = {std::move(left), std::move(right)};
        return result;
    }
    static Expression make_number(uint64_t value)
    {
        Expression result;
        result.value = Number(Number::most_bits, value);
        return result;
    }

    Expression load(Known place) const
    {
        if (place.size == 0 || place.size > Number::most_bits / 8)
            fail("this has no value");
        Expression result;
        result.kind = Expression::Kind::load;
        result.bits = uint32_t(place.size * 8);
        if (const Type *const type = names_.find_type(place.type);
            type && type->kind == Type::Kind::pointer)
            result.target = enter_arrays(type->of);
        result.of = {std::move(place.address)};
        return result;
    }
    // What a pointer leads to.
    Known follow(Expression pointer) const
    {
        const uint32_t target = pointer.target;
        if (pointer.bits != address_bits_)
            fail("a pointer has another size");
        return {std::move(pointer), target, type_at(target).size};
    }

    Known enter_field(Known place, const std::string &name) const
    {
        const Type &type = type_at(place.type);
        if (type.kind != Type::Kind::structure)
            fail("no structure has the field " + name);
        for (const Type::Field &field : type.fields)
            if (field.name == name)
                return {make_binary("+", std::move(place.address), make_number(field.distance)),
                        field.type, type_at(field.type).size};
        fail("no field " + name);
    }
    Known enter_element(Known place, uint32_t type, Expression index) const
    {
        const uint64_t size = type_at(type).size;
        Expression number;
        number.kind = Expression::Kind::cast;
        number.bits = address_bits_;
        number.of = {std::move(index)};
        return {make_binary("+", std::move(place.address),
                            make_binary("*", std::move(number), make_number(size))),
                type, size};
    }

    // Fields and elements behind a place or a value.
    void read_parts(std::optional<Known> &place, Expression &value, const std::string &first)
    {
        const auto enter_fields = [&](const std::string &names)
        {
            for (size_t at = 0; at <= names.size();)
            {
                const size_t end = std::min(names.find('.', at), names.size());
                place = enter_field(std::move(*place), names.substr(at, end - at));
                at = end + 1;
            }
        };
        const auto make_pointer = [&]
        {
            if (place)
                value = load(std::move(*place));
            place = follow(std::move(value));
        };
        if (!first.empty())
            enter_fields(first);
        // Nothing stands in front of them, other than in front of an operation.
        for (;;)
            if (is_here("->"))
            {
                at_ += 2;
                make_pointer();
                enter_fields(read_word());
            }
            else if (is_here("["))
            {
                ++at_;
                if (!place || type_at(place->type).kind != Type::Kind::array)
                    make_pointer();
                const Type &type = type_at(place->type);
                const uint32_t element = type.kind == Type::Kind::array ? type.of : place->type;
                place = enter_element(std::move(*place), element, read_expression());
                expect("]");
            }
            else if (place && is_here("."))
            {
                ++at_;
                enter_fields(read_word());
            }
            else
                return;
    }

    // A variable or a place that has this name or begins with it, as in `name.field`.
    bool find_name(const std::string &word, std::optional<Known> &place, Expression &value,
                   std::string &rest) const
    {
        for (size_t end = word.size(); end != std::string::npos && end != 0;
             end = word.rfind('.', end - 1))
        {
            const std::string name = word.substr(0, end);
            rest = end == word.size() ? "" : word.substr(end + 1);
            if (const auto found = sizes.find(name); found != sizes.end())
            {
                value.kind = Expression::Kind::variable;
                value.name = name;
                value.bits = found->second;
                value.target = targets_.at(name);
                return rest.empty();
            }
            if (const auto found = items_.find(name); found != items_.end())
            {
                place = found->second;
                return true;
            }
        }
        return false;
    }

    // `u32` and so on.
    static std::optional<uint32_t> find_size(const std::string &word, char kind = 'u')
    {
        if (kind == 'u' && word == "bool")
            return 1;
        if (kind == 'u' && word == "memory")
            return 0;
        if (word.size() < 2 || word[0] != kind ||
            !std::all_of(word.begin() + 1, word.end(),
                         [](char one) { return one >= '0' && one <= '9'; }))
            return std::nullopt;
        return uint32_t(std::stoul(word.substr(1)));
    }

    // Statements.

    // The size of a variable, and what it points at. Each star is for one more pointer.
    std::optional<std::pair<uint32_t, uint32_t>> take_type()
    {
        const size_t start = at_;
        const std::string word = look_at_word();
        const std::optional<uint32_t> size = find_size(word);
        at_ += word.size();
        if (at_ >= text_.size() || text_[at_] != ' ')
        {
            // The last one of several results.
            if (size && at_ < text_.size() && text_[at_] == ',')
                return std::make_pair(*size, Type::none);
            at_ = start;
            return std::nullopt;
        }
        std::string text = word + " ";
        ++at_;
        if (at_ < text_.size() && text_[at_] == '*')
        {
            for (++at_; at_ < text_.size() && text_[at_] == '*'; ++at_)
                text += "*";
            for (uint32_t type = 0; type < names_.types.size(); ++type)
                if (const Type &each = names_.types[type]; each.kind != Type::Kind::array &&
                                                           each.kind != Type::Kind::function &&
                                                           names_.to_text(type) == text)
                    return std::make_pair(address_bits_, type);
            fail("no type " + text);
        }
        if (size)
            return std::make_pair(*size, Type::none);
        at_ = start;
        return std::nullopt;
    }

    void read_header()
    {
        if (!take_word("void"))
            do
                if (!take_type())
                    fail("a type is missing");
            while (take(","));
        // The name can have any letters.
        at_ = std::min(text_.find('('), text_.size());
        expect("(");
        while (!take(")"))
        {
            if (!parameters.empty())
                expect(",");
            const auto type = take_type();
            if (!type)
                fail("a type is missing");
            parameters.push_back(read_word());
            const std::string &name = parameters.back();
            // One on the stack is a place in the frame, and no variable.
            const auto found = items_.find(name);
            if (found == items_.end() || !found->second.is_slot)
                declare(name, type->first, type->second);
            else if (std::count(parameters.begin(), parameters.end(), name) != 1)
                fail(name + " is declared twice");
            else if (found->second.size * 8 != type->first)
                fail(name + " has another size on the stack");
        }
        expect("{");
    }
    void declare(const std::string &name, uint32_t size, uint32_t target)
    {
        if (!sizes.emplace(name, size).second || items_.count(name) != 0)
            fail(name + " is declared twice");
        check_points(name);
        targets_[name] = target;
    }
    // `a.b` has to be a field when there is an `a`.
    void check_points(const std::string &name)
    {
        const auto next = items_.lower_bound(name + ".");
        if (next != items_.end() && next->first.compare(0, name.size() + 1, name + ".") == 0)
            fail(name + " seems to have a field");
    }

    Action &add(Action::Kind kind)
    {
        Action &action = actions.emplace_back();
        action.kind = kind;
        action.line = 1 + size_t(std::count(text_.begin(), text_.begin() + ptrdiff_t(at_), '\n'));
        action.is_counted = kind != Action::Kind::go;
        return action;
    }
    // Goes on at an action that comes later. Returns the place of this one.
    size_t add_go(std::vector<Expression> condition = {}, size_t target = 0)
    {
        Action &action = add(Action::Kind::go);
        action.values = std::move(condition);
        action.target = target;
        return actions.size() - 1;
    }

    void read_block()
    {
        expect("{");
        add(Action::Kind::nothing);
        while (!take("}"))
            read_statement();
    }
    Expression read_condition()
    {
        Expression condition = read_expression();
        if (condition.bits != 1)
            fail("a condition is no truth value");
        return condition;
    }

    void read_statement()
    {
        const std::string word = look_at_word();
        if (word == "if")
            return read_if();
        if (word == "for" || word == "while" || word == "do")
            return read_loop();
        if (take_word("break") || take_word("continue"))
        {
            if (loops_.empty())
                fail("no loop to leave");
            (word == "break" ? loops_.back().breaks : loops_.back().continues).push_back(add_go());
            actions.back().is_counted = true;
            return expect(";");
        }
        if (take_word("goto"))
        {
            const size_t go = add_go();
            actions.back().is_counted = true;
            open_labels_.emplace_back(go, read_word());
            return expect(";");
        }
        if (take_word("stop"))
        {
            add(Action::Kind::stop);
            return expect(";");
        }
        if (take_word("return"))
        {
            add(Action::Kind::returns);
            if (!is_next(";"))
                read_values(actions.back());
            return expect(";");
        }
        if (take_word("out"))
        {
            add(Action::Kind::out).name = read_word();
            expect("=");
            actions.back().values.push_back(read_expression());
            return expect(";");
        }
        const size_t start = at_;
        if (!word.empty())
        {
            at_ += word.size();
            if (at_ < text_.size() && text_[at_] == ':')
            {
                ++at_;
                if (!labels_.emplace(word, actions.size()).second)
                    fail("the label " + word + " is there twice");
                // Rounds that begin here do not come to the line before it.
                if (!actions.empty() && actions.back().kind == Action::Kind::nothing)
                    actions.back().is_least = true;
                return;
            }
            at_ = start;
            // A declaration has a name after the type.
            if (const auto type = take_type())
            {
                declare(read_word(), type->first, type->second);
                while (take(","))
                {
                    if (type->second != Type::none)
                        expect("*");
                    declare(read_word(), type->first, type->second);
                }
                return expect(";");
            }
        }
        read_assignment();
    }

    void read_assignment()
    {
        const size_t start = at_;
        Action action;
        action.kind = Action::Kind::assign;
        if (!is_call())
        {
            do
            {
                action.to.push_back(is_next("*") ? read_prefix() : read_single());
                if (action.to.back().kind != Expression::Kind::variable &&
                    action.to.back().kind != Expression::Kind::load)
                    fail("this cannot get a value");
            } while (take(","));
            expect("=");
        }
        action.line = 1 + size_t(std::count(text_.begin(), text_.begin() + ptrdiff_t(start), '\n'));
        action.is_counted = true;
        if (take_word("memory"))
        {
            action.kind = Action::Kind::remember;
            if (action.to.size() != 1 || action.to[0].bits != 0)
                fail("this is no variable for memory");
        }
        else
            read_values(action);
        expect(";");
        if (action.kind == Action::Kind::assign && action.to.size() != action.values.size())
            fail("another number of values");
        if (action.kind == Action::Kind::assign)
            for (size_t at = 0; at < action.to.size(); ++at)
                if (action.values[at].bits > action.to[at].bits)
                    fail("a value is too large");
        actions.push_back(std::move(action));
    }

    // Whether a function comes next, and what it gets.
    bool is_call()
    {
        // `(*x)(y)`, and not `(*x)->y`.
        if (is_next("(*"))
        {
            size_t end = at_;
            for (size_t depth = 0; end < text_.size(); ++end)
            {
                depth += text_[end] == '(';
                if (text_[end] == ')' && --depth == 0)
                    break;
            }
            return text_.compare(end, 2, ")(") == 0;
        }
        const std::string word = look_at_word();
        if (word.empty() || find_size(word) || find_size(word, 's') || is_known(word))
            return false;
        return text_.compare(at_ + word.size(), 1, "(") == 0;
    }
    static bool is_known(const std::string &word)
    {
        return word == "join" || word == "parity" || word == "clz" || word == "ctz" ||
               word == "popcount";
    }
    void read_values(Action &action)
    {
        if (!is_call())
        {
            do
                action.values.push_back(read_expression());
            while (take(","));
            return;
        }
        if (action.kind == Action::Kind::assign)
            action.kind = Action::Kind::call;
        if (take("(*"))
        {
            action.function = read_expression();
            expect(")");
        }
        else
        {
            action.name = read_word();
            if (const auto found = items_.find(action.name); found != items_.end())
                action.function = found->second.address;
            else if (const std::string &name = action.name;
                     name.size() > 2 && name.compare(0, 2, "f_") == 0 &&
                     name.find_first_not_of("0123456789abcdef", 2) == std::string::npos)
            {
                action.function.emplace();
                action.function->kind = Expression::Kind::address;
                action.function->name = "m_" + name.substr(2);
                action.function->bits = address_bits_;
            }
        }
        expect("(");
        while (!take(")"))
        {
            if (!action.values.empty() || !action.others.empty() || action.has_more)
                expect(",");
            if (take("..."))
            {
                if (action.has_more || !action.others.empty())
                    fail("more arguments at the wrong place");
                action.has_more = true;
            }
            else if (const std::string name = look_at_word();
                     !name.empty() && text_.compare(at_ + name.size(), 1, ":") == 0)
            {
                at_ += name.size() + 1;
                action.others.emplace_back(name, read_expression());
            }
            else if (action.has_more)
                fail("an argument behind the last one");
            else
                action.values.push_back(read_expression());
        }
    }

    void read_if()
    {
        take_word("if");
        expect("(");
        const size_t skip = add_go({read_condition()});
        expect(")");
        read_block();
        if (!take_word("else"))
        {
            actions[skip].target = actions.size();
            return;
        }
        const size_t end = add_go();
        actions[skip].target = actions.size();
        if (look_at_word() == "if")
            read_if();
        else
            read_block();
        actions[end].target = actions.size();
    }

    struct Loop
    {
        std::vector<size_t> breaks, continues;
    };

    void read_loop()
    {
        const std::string kind = read_word();
        loops_.emplace_back();
        size_t start, next;
        if (kind == "do")
        {
            start = actions.size();
            read_block();
            next = actions.size();
            if (!take_word("while"))
                fail("the condition of a loop is missing");
            expect("(");
            loops_.back().breaks.push_back(add_go({read_condition()}));
            expect(")");
            add(Action::Kind::nothing);
            add_go({}, start);
            expect(";");
        }
        else
        {
            std::vector<Action> step;
            expect("(");
            if (kind == "for")
            {
                read_assignment();
                actions.back().is_counted = false;
            }
            start = actions.size();
            if (kind == "while" || !is_next(";"))
                loops_.back().breaks.push_back(add_go({read_condition()}));
            if (kind == "for")
            {
                expect(";");
                Action action;
                action.kind = Action::Kind::assign;
                action.to.push_back(read_single());
                expect("=");
                action.values.push_back(read_expression());
                step.push_back(std::move(action));
            }
            expect(")");
            read_block();
            next = actions.size();
            actions.insert(actions.end(), step.begin(), step.end());
            add_go({}, start);
        }
        for (size_t each : loops_.back().breaks)
            actions[each].target = actions.size();
        for (size_t each : loops_.back().continues)
            actions[each].target = next;
        loops_.pop_back();
    }

    // Expressions, from the weakest operation to the strongest.

    Expression read_expression()
    {
        Expression condition = read_binary(0);
        if (!take("?"))
            return condition;
        if (condition.bits != 1)
            fail("a condition is no truth value");
        Expression result;
        result.kind = Expression::Kind::choice;
        Expression yes = read_expression();
        expect(":");
        Expression no = read_expression();
        result.bits = std::max(yes.bits, no.bits);
        result.target = yes.target != Type::none ? yes.target : no.target;
        result.of = {std::move(condition), std::move(yes), std::move(no)};
        return result;
    }

    // The operations of a level, longer ones first.
    static const std::vector<std::vector<std::string>> &levels()
    {
        static const std::vector<std::vector<std::string>> all = {
            {"||"},
            {"&&"},
            {"|"},
            {"^"},
            {"&"},
            {"==", "!="},
            {"<=s", ">=s", "<s", ">s", "<=", ">=", "<", ">"},
            {"<<", ">>s", ">>"},
            {"+", "-"},
            {"*", "/s", "%s", "/", "%"}};
        return all;
    }
    // Operations have a space on each side.
    std::string take_operation(size_t level)
    {
        if (at_ >= text_.size() || text_[at_] != ' ')
            return "";
        for (const std::string &each : levels()[level])
            if (text_.compare(at_ + 1, each.size() + 1, each + " ") == 0)
            {
                at_ += each.size() + 2;
                return each;
            }
        return "";
    }

    Expression read_binary(size_t level)
    {
        if (level == levels().size())
            return read_prefix();
        Expression left = read_binary(level + 1);
        for (std::string operation = take_operation(level); !operation.empty();
             operation = take_operation(level))
        {
            Expression result;
            result.kind = Expression::Kind::binary;
            result.name = operation;
            Expression right = read_binary(level + 1);
            const bool is_shift = level == 7;
            const bool is_comparison = level == 5 || level == 6, is_logical = level < 2;
            if (is_logical && (left.bits != 1 || right.bits != 1))
                fail("no truth values for " + operation);
            if (is_shift && left.bits == 0)
                fail("a shift of a number without a size");
            // C counts elements there, and the text counts bytes.
            if (level == 8)
                for (const Expression *each : {&left, &right})
                    if (each->target != Type::none && type_at(each->target).size != 1)
                        fail("a sum with a pointer");
            // A number has the size of the other operand.
            if (operation.back() == 's' && !is_shift &&
                (left.bits == 0 ? right.bits == 0 : right.bits != 0 && left.bits != right.bits))
                fail("different sizes for " + operation);
            result.bits = is_logical || is_comparison ? 1
                          : is_shift                  ? left.bits
                                                      : std::max(left.bits, right.bits);
            result.of = {std::move(left), std::move(right)};
            left = std::move(result);
        }
        return left;
    }

    Expression read_prefix()
    {
        for (const char *each : {"!", "~", "-"})
            if (take(each))
            {
                Expression result;
                result.kind = Expression::Kind::prefix;
                result.name = each;
                result.of = {read_prefix()};
                result.bits = result.of[0].bits;
                if ((result.name == "!") != (result.bits == 1))
                    fail("another size is expected after " + result.name);
                return result;
            }
        if (take("*"))
            return load(follow(read_prefix()));
        if (take("&"))
        {
            // `&m_4010`, and not `&older.u64[…]->x`.
            const size_t start = at_;
            const std::string word = is_next("(") ? "" : read_word();
            std::optional<Known> place;
            Expression result;
            std::string rest;
            if (!word.empty() && !is_here("[") && !find_name(word, place, result, rest))
            {
                result.kind = Expression::Kind::address;
                result.name = word;
                result.bits = address_bits_;
                return result;
            }
            at_ = start;
            place = std::nullopt;
            result = Expression();
            read_place(place, result);
            if (!place)
                fail("this has no address");
            place->address.target = enter_arrays(place->type);
            return std::move(place->address);
        }
        return read_single();
    }

    Expression read_single()
    {
        Expression result;
        std::optional<Known> place;
        read_place(place, result);
        return place ? load(std::move(*place)) : result;
    }

    // A place in memory that has a name or a type, or else a value.
    void read_place(std::optional<Known> &place, Expression &result)
    {
        std::string rest;
        if (take("("))
        {
            result = read_expression();
            expect(")");
            return read_parts(place, result, rest);
        }
        std::string word = read_word();
        if (word[0] >= '0' && word[0] <= '9')
        {
            const bool is_hexadecimal = word.compare(0, 2, "0x") == 0;
            result.value = is_hexadecimal ? Number::from_text(Number::most_bits, word.substr(2))
                                          : Number(Number::most_bits, std::stoull(word));
            return;
        }
        if (word == "true" || word == "false")
        {
            result.bits = 1;
            result.value = Number(Number::most_bits, word == "true");
            return;
        }
        if (const size_t point = word.rfind('.');
            point != std::string::npos && is_here("[") && find_size(word.substr(point + 1)))
        {
            // Otherwise it is a field with such a name.
            const std::string name = word.substr(0, point);
            if (sizes.count(name) != 0 && sizes.at(name) == 0)
            {
                result.name = name;
                word.erase(0, point + 1);
            }
        }
        const std::optional<uint32_t> size = find_size(word);
        if (size && *size != 0 && is_here("[") && take("["))
        {
            result.kind = Expression::Kind::load;
            result.bits = *size;
            result.of = {read_expression()};
            expect("]");
            // A pointer that was in memory before.
            if (const Type *const type = find_number(result.of[0].target, result.bits / 8);
                type && type->kind == Type::Kind::pointer)
                result.target = enter_arrays(type->of);
            return read_parts(place, result, rest);
        }
        const std::optional<uint32_t> signed_size = find_size(word, 's');
        if ((size || signed_size) && is_here("(") && take("("))
        {
            result.kind = size ? Expression::Kind::cast : Expression::Kind::cast_signed;
            result.bits = size ? *size : *signed_size;
            result.of = {read_expression()};
            expect(")");
            if (signed_size && (result.of[0].bits == 0 || result.of[0].bits > result.bits))
                fail("an extension to fewer bits");
            return;
        }
        if (is_here("<") || is_here("("))
        {
            result.kind = Expression::Kind::named;
            result.name = word;
            if (take("<"))
            {
                result.bits = uint32_t(std::stoul(read_word()));
                expect(">");
            }
            else if (!is_known(word))
                fail("a call in an expression");
            expect("(");
            while (!take(")"))
            {
                if (!result.of.empty())
                    expect(",");
                result.of.push_back(read_expression());
                if (result.of.back().bits == 0)
                    fail("an operand of " + word + " has no size");
            }
            if (is_known(word))
            {
                if (result.of.empty())
                    fail(word + " has no operands");
                for (const Expression &each : result.of)
                    result.bits += each.bits;
                if (word != "join" && result.of.size() != 1)
                    fail(word + " has too many operands");
                if (word == "parity")
                    result.bits = 1;
            }
            return;
        }
        if (!find_name(word, place, result, rest))
            fail(word + " is not declared");
        read_parts(place, result, rest);
    }

    const std::string &text_;
    const uint32_t address_bits_;
    const Names names_;
    std::map<std::string, Known> items_;
    // What variables point at.
    std::map<std::string, uint32_t> targets_;
    size_t at_ = 0;
    std::map<std::string, size_t> labels_;
    std::vector<std::pair<size_t, std::string>> open_labels_;
    std::vector<Loop> loops_;
};

// What the text of a function has to do with the function, besides what it says.
// Throws when the lines of a text do not have all instructions that give a variable a value, or
// have another one.
inline void check_sources(const Outline &outline, const Text &text)
{
    const auto has = [](const std::vector<Outline::Source> &all, const Outline::Source &wanted)
    { return std::find(all.begin(), all.end(), wanted) != all.end(); };
    std::map<Term, std::vector<Outline::Source>, IsOlder> given;
    for (const Line &line : text.lines)
        for (const Outline::Given &each : line.given)
        {
            std::vector<Outline::Source> &all = given[each.to];
            all.insert(all.end(), each.sources.begin(), each.sources.end());
        }
    std::map<Term, std::vector<Outline::Source>, IsOlder> expected;
    const auto expect = [&](Term to, Term value, const std::vector<Outline::Source> &sources)
    {
        // It stays as it is, and no line says so.
        if (to != value)
            expected[to].insert(expected[to].end(), sources.begin(), sources.end());
    };
    for (const Outline::Node &node : outline.nodes)
    {
        for (const Outline::Statement &statement : node.statements)
            for (size_t at = 0; at < statement.to.size(); ++at)
                expect(statement.to[at], statement.value, statement.sources.at(at));
        for (const Outline::Way &way : node.ways)
            for (const Outline::Given &each : way.values)
                expect(each.to, each.value, each.sources);
    }
    for (const auto &[name, term] : text.variables)
    {
        // The lines of a counter in `for` do not have its values.
        const std::optional<VariableLines> lines = find_variable(text, name);
        if (lines && std::any_of(lines->set.begin(), lines->set.end(), [&](size_t line)
                                 { return text.lines[line].tokens[0].text == "for"; }))
            continue;
        for (const Outline::Source &each : expected[term])
            if (!has(given[term], each))
                throw std::runtime_error("no line has the instruction at " +
                                         to_hexadecimal(each.address) + " for " + name);
        for (const Outline::Source &each : given[term])
            if (!has(expected[term], each))
                throw std::runtime_error("a line has the instruction at " +
                                         to_hexadecimal(each.address) + ", and " + name +
                                         " does not");
    }
}

struct TextSubject
{
    TextSubject(const Subject &function, Outline &&made, const Signature &its_signature,
                const std::string &written_text, Text its_text)
        : subject(function), outline(std::move(made)), signature(its_signature),
          written(std::move(its_text)), text(written_text),
          program(text, function.code.address_bits, written.names),
          notes(list_variables(function.code, outline, its_signature, written)),
          slots(written.names.slots)
    {
        for (const Outline::Variable &each : outline.variables)
            for (const auto &[name, term] : written.variables)
                if (term == each.term)
                    variables.emplace(name, &each);
        for (size_t at = 0; at < written.lines.size(); ++at)
        {
            if (const auto &place = written.lines[at].statement)
                statements[at + 1] = &outline.nodes[place->first].statements[place->second];
            lines.push_back(
                {written.lines[at].ways, written.lines[at].node, written.lines[at].is_start});
            if (lines[at].is_start != (at == 0))
                throw std::runtime_error("another line than the first one has the start");
        }
        for (const Action &action : program.actions)
            if (action.is_counted &&
                lines.at(action.line - 1).ways.empty() != lines[action.line - 1].node.has_value())
                throw std::runtime_error("nobody knows how often execution comes to line " +
                                         std::to_string(action.line));
        check_parameters();
        check_sources(outline, written);
    }

    // Those that the signature has come first, in its order, and none is missing between them.
    void check_parameters() const
    {
        const auto &known = signature.parameters;
        size_t count = 0;
        for (size_t at = 0; at < program.parameters.size(); ++at)
            if (const auto found = variables.find(program.parameters[at]); found != variables.end())
                for (size_t number = 0; number < known.size(); ++number)
                    if (is_same(known[number], *found->second))
                    {
                        if (number != at)
                            throw std::runtime_error("another place for " + found->first);
                        count = number + 1;
                    }
        for (size_t number = 0; number < known.size(); ++number)
            if (!known[number].is_guess)
                count = number + 1;
        if (program.parameters.size() < count)
            throw std::runtime_error("parameters are missing");
        for (size_t number = 0; number < std::min(known.size(), program.parameters.size());
             ++number)
            for (const auto &[distance, item] : slots)
                if (item.name == program.parameters[number] &&
                    (known[number].place || uint64_t(distance) != known[number].distance))
                    throw std::runtime_error(item.name + " is at another place in the frame");
        // One that is only possible is in the first line, too, when something uses it.
        for (const auto &[distance, item] : slots)
            for (const Signature::Parameter &each : known)
                if (!each.place && each.distance == uint64_t(distance) &&
                    std::count(program.parameters.begin(), program.parameters.end(), item.name) ==
                        0)
                    throw std::runtime_error("the first line does not have " + item.name);
        // Also those that only the first line has.
        for (const std::string &each : program.parameters)
            if (const auto note = notes.find(each);
                note == notes.end() || note->second.kind != Outline::Variable::Kind::parameter)
                throw std::runtime_error("nobody knows what the parameter " + each + " is");
        for (const auto &[name, note] : notes)
            if ((note.kind == Outline::Variable::Kind::parameter) !=
                (std::count(program.parameters.begin(), program.parameters.end(), name) != 0))
                throw std::runtime_error(name + " is a parameter that is not there");
    }

    const Subject &subject;
    Outline outline;
    Signature signature;
    Text written;
    std::string text;
    TextReader program;
    std::map<std::string, VariableNote> notes;
    // Places in the frame with a name.
    std::map<int64_t, Names::Item> slots;
    std::map<std::string, const Outline::Variable *> variables;
    // By the number of the line. They tell which registers have the results of a call, and which
    // step gets something from elsewhere.
    std::map<size_t, const Outline::Statement *> statements;
    // Where each line is in the model. The first one is at the start.
    struct LinePlace
    {
        std::vector<Ways::Way> ways;
        std::optional<uint32_t> node;
        bool is_start = false;
    };
    std::vector<LinePlace> lines;
};

// How the functions of the tests get their arguments. Either one register has a result, or all
// that do not belong to the caller.
inline Signature make_signature(const Code &code, bool has_all_results)
{
    const bool is_random = std::any_of(code.registers.begin(), code.registers.end(),
                                       [](const Register &each) { return each.name == "r0"; });
    const auto find = [&](const char *name) -> const Register *
    {
        for (const Register &each : code.registers)
            if (each.name == name)
                return &each;
        return nullptr;
    };
    Signature signature;
    for (const char *name : {"rdi", "rsi", "rdx", "rcx", "r8", "r9"})
        if (const Register *found = find(name); found && !is_random)
            signature.parameters.push_back(
                {"a" + std::to_string(signature.parameters.size() + 1), found->place, 0, 64});
    for (const char *name : {"rbx", "rbp", "r12", "r13", "r14", "r15"})
        if (const Register *found = find(name))
            signature.saved.push_back(found->place);
    for (const char *name : {"r6", "r7"})
        if (const Register *found = find(name); found && is_random)
            signature.saved.push_back(found->place);
    for (const char *name : {"rdi", "rsi", "rdx", "rcx", "r8", "r9", "r1", "r3", "r4"})
        if (const Register *found = find(name); found && is_random == (name[1] < '5'))
            signature.passed.push_back(found->place);
    for (const Register *each : list_large_registers(code))
        if (!each->is_temporary && each->place.offset != code.stack_pointer &&
            std::find(signature.saved.begin(), signature.saved.end(), each->place) ==
                signature.saved.end() &&
            (has_all_results ? each->place.size <= 64 : each->name == (is_random ? "r0" : "rax")))
            signature.results.push_back(each->place);
    return signature;
}

// Random names and types. Many names are taken already, and no type has to fit to what it is for.
struct RandomNames
{
    explicit RandomNames(uint64_t seed, uint32_t address_bits) : random{seed}
    {
        const auto add = [&](Type::Kind kind, uint64_t size, uint32_t of)
        {
            names.types.push_back({kind, "", size, of, {}});
            return uint32_t(names.types.size() - 1);
        };
        for (uint64_t size : {1, 2, 4, 8, 16})
            parts.push_back(add(Type::Kind::value, size, Type::none));
        std::vector<uint32_t> structures;
        for (size_t at = 0; at < 4; ++at)
            structures.push_back(add(Type::Kind::structure, 4 + random.below(40), Type::none));
        for (uint32_t type = 0, count = uint32_t(names.types.size()); type < count; ++type)
            pointers.push_back(add(Type::Kind::pointer, address_bits / 8, type));
        pointers.push_back(add(Type::Kind::pointer, address_bits / 8, pointers[3]));
        parts.insert(parts.end(), pointers.begin(), pointers.end());
        for (uint32_t structure : structures)
        {
            names.types[structure].name = name();
            make_fields(names.types[structure]);
            // A larger one can have it as a part, and so can arrays.
            parts.push_back(structure);
            for (uint32_t type : {structure, parts[random.below(uint32_t(parts.size()))]})
                if (const uint64_t size = names.types[type].size; size != 0)
                    parts.push_back(add(Type::Kind::array, size * (1 + random.below(5)), type));
        }
        // Pointers to arrays, to functions and to what has no size.
        for (size_t at = 0; at < 4; ++at)
            pointers.push_back(add(Type::Kind::pointer, address_bits / 8, random_part()));
        parts.push_back(add(Type::Kind::array, 0, parts[random.below(5)]));
        pointers.push_back(add(Type::Kind::pointer, address_bits / 8, parts.back()));
        pointers.push_back(add(Type::Kind::pointer, address_bits / 8, Type::none));
        for (size_t at = 0; at < 3; ++at)
            functions.push_back(
                add(Type::Kind::function, 0, pointers[random.below(uint32_t(pointers.size()))]));
        pointers.push_back(add(Type::Kind::pointer, address_bits / 8, functions[0]));
    }
    uint32_t random_part() { return parts[random.below(uint32_t(parts.size()))]; }

    void add_items(const std::vector<uint64_t> &addresses)
    {
        uint64_t end = 0;
        for (uint64_t address : addresses)
        {
            const uint64_t start =
                std::max(end, address - std::min<uint64_t>(address, random.below(20)));
            if (start > address || random.happens(5))
                continue;
            Names::Item item = make_item();
            if (random.happens(4))
                item = {name(), 0, functions[random.below(3)]};
            end = start + std::max<uint64_t>(item.size, 1);
            names.items[item.size == 0 ? address : start] = item;
            end = std::max(end, address + 1);
        }
    }
    void add_slots(int64_t first, int64_t last)
    {
        for (int64_t at = first; at < last;)
        {
            const Names::Item item = make_item();
            if (!random.happens(4) && item.size != 0)
                names.slots[at] = item;
            at += std::max<int64_t>(int64_t(item.size), 1);
        }
    }
    void change(Signature &signature)
    {
        for (Signature::Parameter &each : signature.parameters)
        {
            each.name = name();
            each.type = random.happens(4) || each.bits != names.types[pointers[0]].size * 8
                            ? Type::none
                            : pointers[random.below(uint32_t(pointers.size()))];
            each.is_guess = random.happens(2);
        }
        signature.result_type = random.happens(2) ? pointers[0] : Type::none;
    }

    std::string name()
    {
        static const char *const all[] = {"a1",        "a2",        "v1",   "v2",     "i",
                                          "j",         "count",     "u32",  "older",  "x",
                                          "x.y",       "x.y.0",     "next", "data",   "if",
                                          "local_8",   "data.next", "",     "m_4010", "size",
                                          "operator=", "x0_64",     "f",    "rdi",    "7up",
                                          "memory",    ".hidden",   "table"};
        return all[random.below(sizeof all / sizeof *all)];
    }

    Names names;
    Random random;
    std::vector<uint32_t> parts, pointers, functions;

  private:
    Names::Item make_item()
    {
        const uint32_t type = parts[random.below(uint32_t(parts.size()))];
        const uint64_t size = names.types[type].size;
        if (random.happens(4) || size == 0)
            return {name(), 1 + random.below(24), Type::none};
        return {name(), size, type};
    }
    void make_fields(Type &type)
    {
        for (uint64_t at = 0; at < type.size;)
        {
            const uint32_t part = parts[random.below(uint32_t(parts.size()))];
            const uint64_t size = names.types[part].size;
            if (size == 0 || at + size > type.size)
            {
                ++at;
                continue;
            }
            type.fields.push_back({name(), at, part});
            // Otherwise the next one is at the same place, as in a union.
            if (!random.happens(5))
                at += size;
        }
    }
};

// The text of a model, in both ways, and one of them with names. The model can have more
// assumptions afterwards.
class Texts
{
  public:
    struct Numbers
    {
        std::atomic<size_t> texts{0}, lines{0}, jumps{0}, runs{0}, older_memories{0}, gaps{0},
            fields{0};
        // Values of variables that are where the text says: in a register, returned, stored, and
        // from the caller, and how many of them come on a way. Others come on a way where the
        // text knows no place, and for some lines nobody knows when they were executed.
        std::atomic<size_t> in_register{0}, returned{0}, stored{0}, given{0}, on_way{0},
            without_place{0}, without_time{0};
    };

    // Without `wanted`, some texts have other options than usual.
    Texts(const Subject &subject, Model &model, std::string name, Numbers &numbers,
          const OutlineOptions *wanted = nullptr)
        : name_(std::move(name)), numbers_(numbers)
    {
        for (const bool has_all_results : {false, true})
        {
            Signature signature = make_signature(subject.code, has_all_results);
            uint64_t seed = 1;
            for (char each : name_)
                seed = mix(seed ^ uint8_t(each));
            RandomNames random(seed, subject.code.address_bits);
            const bool has_names = has_all_results == (seed % 2 == 0);
            if (has_names)
            {
                // Random functions have none of their own.
                const bool is_empty = signature.parameters.empty();
                for (const Register &each : subject.code.registers)
                    if (is_empty && each.name.size() == 2 && each.name[0] == 'r' &&
                        each.name[1] < '6' && random.random.below(4) != 0)
                    {
                        const uint32_t size = random.random.happens(3) ? 4 : 8;
                        signature.parameters.push_back(
                            {"", Place{each.place.offset, size}, 0, size * 8});
                    }
                // Behind the address to which the function returns.
                for (uint64_t distance = 8; is_empty && distance < 40; distance += 8)
                    if (random.random.happens(2))
                        signature.parameters.push_back(
                            {"", std::nullopt, distance, random.random.happens(3) ? 32u : 64u});
                random.change(signature);
            }
            // The last resort for values from before is rare, unless nothing else is allowed.
            OutlineOptions options;
            if (random.random.happens(8))
                options.most_splits = 0;
            options.has_older_memory = !random.random.happens(8);
            if (wanted)
                options = *wanted;
            Outline outline = make_outline(model, signature, options);
            tidy(outline);
            numbers_.older_memories += outline.older_memories;
            if (has_names)
            {
                random.add_items(list_addresses(subject.code, outline));
                random.add_slots(-200, 100);
                for (const Block &block : subject.code.blocks)
                    for (const Mark &mark : block.marks)
                        if (random.random.happens(4) && !subject.registers.empty())
                            random.names.variables.push_back(
                                {random.name(), mark.address,
                                 subject
                                     .registers[random.random.below(
                                         uint32_t(subject.registers.size()))]
                                     ->place});
            }
            add(subject, std::move(outline), signature, has_names ? random.names : Names());
        }
    }
    // The text of an outline that is there already.
    Texts(const Subject &subject, Outline outline, const Signature &signature, std::string name,
          Numbers &numbers)
        : name_(std::move(name)), numbers_(numbers)
    {
        add(subject, std::move(outline), signature, Names());
    }

    void compare(const Trace &trace, Inputs &inputs, const std::string &run, const Model &model);
    // Gets every execution that is as in the text, and tells what else is wrong, or nothing.
    std::function<std::string(const TextSubject &, const Trace &, Inputs &)> also;

    static std::string write(const Code &code, Model &model, const Signature &signature)
    {
        Outline outline = make_outline(model, signature);
        tidy(outline);
        return to_text(write_text(code, outline, signature, Names()));
    }

  private:
    void add(const Subject &subject, Outline outline, const Signature &signature,
             const Names &names)
    {
        const Text text = write_text(subject.code, outline, signature, names);
        const std::string written = to_text(text);
        ++numbers_.texts;
        numbers_.lines += text.lines.size();
        numbers_.jumps += text.jumps;
        size_t jumps = 0;
        for (const Line &line : text.lines)
            for (const Token &token : line.tokens)
            {
                numbers_.fields += token.kind == Token::Kind::field;
                jumps += token.kind == Token::Kind::keyword && token.text == "goto";
            }
        check(jumps == text.jumps, name_ + ": the number of jumps is wrong");
        try
        {
            all_.push_back(std::make_unique<TextSubject>(subject, std::move(outline), signature,
                                                         written, text));
        }
        catch (const std::exception &problem)
        {
            check(false, name_ + ", text: " + problem.what() + "\n" + written);
        }
    }

    std::string name_;
    Numbers &numbers_;
    std::vector<std::unique_ptr<TextSubject>> all_;
};

inline void print(const Texts::Numbers &numbers)
{
    std::printf("%zu texts with %zu lines, %zu jumps and %zu fields, %zu with memory as it was "
                "before; %zu runs, %zu of them with a variable that has no value\n",
                numbers.texts.load(), numbers.lines.load(), numbers.jumps.load(),
                numbers.fields.load(), numbers.older_memories.load(), numbers.runs.load(),
                numbers.gaps.load());
    std::printf("values that are where the text says: %zu in registers, %zu from calls, %zu stored "
                "and %zu from the caller, %zu of them on a way; %zu on a way without a place, %zu "
                "in lines without a time\n",
                numbers.in_register.load(), numbers.returned.load(), numbers.stored.load(),
                numbers.given.load(), numbers.on_way.load(), numbers.without_place.load(),
                numbers.without_time.load());
    for (const auto &[count, least] : {std::pair(numbers.in_register.load(), size_t(1000000)),
                                       std::pair(numbers.returned.load(), size_t(3000000)),
                                       std::pair(numbers.stored.load(), size_t(10000)),
                                       std::pair(numbers.given.load(), size_t(1000000)),
                                       std::pair(numbers.on_way.load(), size_t(300000))})
        check(count >= least, "fewer values than before are compared with their places: " +
                                  std::to_string(count) + " of " + std::to_string(least));
}

// What the expressions of a text mean.
class TextValues
{
  public:
    explicit TextValues(uint32_t address_bits) : address_bits_(address_bits) {}
    virtual ~TextValues() = default;

    // With at least as many bits as the expression has. None asks for its own.
    Number evaluate(const Expression &expression, uint32_t bits)
    {
        if (bits == 0)
            bits = expression.bits;
        if (expression.bits > bits)
            fail("a value is too large");
        if (expression.bits == 0)
            return evaluate_free(expression, bits);
        return zero_extend(find(expression), bits);
    }

  protected:
    [[noreturn]] static void fail(const std::string &problem) { throw std::runtime_error(problem); }

    virtual Number variable(const std::string &name, uint32_t bits) = 0;
    // `memory` is a variable that holds all of it, or nothing for the memory of now.
    virtual uint8_t byte(const std::string &memory, uint64_t address) = 0;
    virtual uint64_t locate(const std::string &name) = 0;
    virtual Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) = 0;

    static uint64_t find_address(const std::string &name, uint64_t stack, Environment &program)
    {
        const auto has = [&](const std::string &start)
        { return name.compare(0, start.size(), start) == 0; };
        const auto number = [&](size_t from)
        { return std::stoull(name.substr(from), nullptr, 16); };
        return name == "return_address" ? stack
               : has("local_")          ? stack - number(6)
               : has("stack_")          ? stack + number(6)
               : has("m_")              ? program.locate(number(2))
                                        : throw std::runtime_error("no address of " + name);
    }
    static Number resize(const Number &value, uint32_t bits)
    {
        return bits <= value.bits() ? extract(value, 0, bits) : zero_extend(value, bits);
    }
    uint64_t shorten(uint64_t address) const { return address & mask_of(address_bits_); }
    uint64_t address_of(const Expression &load)
    {
        return evaluate(load.of[0], address_bits_).low();
    }

  private:
    // A number that gets its size from elsewhere, and has to fit.
    Number evaluate_free(const Expression &expression, uint32_t bits)
    {
        if (bits == 0)
            fail("a number has no size");
        if (expression.kind == Expression::Kind::choice)
            return evaluate(expression.of[evaluate(expression.of[0], 1).is_zero() ? 2 : 1], bits);
        const bool is_negative = expression.kind == Expression::Kind::prefix;
        const Expression &number = is_negative ? expression.of[0] : expression;
        if (number.kind != Expression::Kind::number)
            fail("a calculation with numbers alone");
        const Number result = extract(number.value, 0, bits);
        if (zero_extend(result, Number::most_bits) != number.value)
            fail("a number is too large");
        if (is_negative && expression.name == "!")
            fail("a number is no condition");
        return !is_negative ? result : expression.name == "-" ? negate(result) : bit_not(result);
    }

    Number find(const Expression &expression)
    {
        const uint32_t bits = expression.bits;
        const auto of = [&](size_t at, uint32_t size = 0)
        { return evaluate(expression.of.at(at), size); };
        switch (expression.kind)
        {
        case Expression::Kind::number:
            return extract(expression.value, 0, bits);
        case Expression::Kind::variable:
            return variable(expression.name, bits);
        case Expression::Kind::load:
        {
            const uint64_t address = address_of(expression);
            uint8_t bytes[Number::most_bits / 8];
            for (uint32_t at = 0; at < bits / 8; ++at)
                bytes[at] = byte(expression.name, shorten(address + at));
            return Number::from_bytes(bytes, bits / 8);
        }
        case Expression::Kind::cast:
            return expression.of[0].bits == 0 ? of(0, bits) : resize(of(0), bits);
        case Expression::Kind::cast_signed:
            return sign_extend(of(0), bits);
        case Expression::Kind::choice:
            return of(of(0).is_zero() ? 2 : 1, bits);
        case Expression::Kind::binary:
            return calculate(expression);
        case Expression::Kind::prefix:
            return expression.name == "-" ? negate(of(0)) : bit_not(of(0));
        case Expression::Kind::named:
            return calculate_named(expression);
        case Expression::Kind::address:
            break;
        }
        return Number(bits, shorten(locate(expression.name)));
    }

    Number calculate(const Expression &expression)
    {
        const std::string &name = expression.name;
        const Expression &left = expression.of[0], &right = expression.of[1];
        if (name == "&&" || name == "||")
        {
            const bool first = !evaluate(left, 1).is_zero();
            return first == (name == "||") ? Number(1, first) : evaluate(right, 1);
        }
        const uint32_t size = std::max(left.bits, right.bits);
        if (name == "<<" || name == ">>" || name == ">>s")
        {
            const Number value = evaluate(left, 0);
            const Number distance = evaluate(right, right.bits == 0 ? 64 : 0);
            const uint64_t by = distance.is_short() ? distance.low() : ~uint64_t(0);
            return name == "<<"   ? shift_left(value, by)
                   : name == ">>" ? shift_right(value, by)
                                  : shift_right_signed(value, by);
        }
        if (size == 0)
            fail("a calculation with numbers alone");
        const Number a = evaluate(left, size), b = evaluate(right, size);
        const auto truth = [](bool value) { return Number(1, value); };
        if (name == "==" || name == "!=")
            return truth((a == b) == (name == "=="));
        if (name[0] == '<' || name[0] == '>')
        {
            const bool is_signed = name.back() == 's', has_equal = name.find('=') != name.npos;
            if (has_equal && a == b)
                return truth(true);
            return truth(a != b &&
                         (is_signed ? is_less(a, b) : is_below(a, b)) == (name[0] == '<'));
        }
        if ((name[0] == '/' || name[0] == '%') && b.is_zero())
            fail("a division by zero");
        return name == "+"    ? add(a, b)
               : name == "-"  ? subtract(a, b)
               : name == "*"  ? multiply(a, b)
               : name == "/"  ? divide(a, b)
               : name == "/s" ? divide_signed(a, b)
               : name == "%"  ? remainder(a, b)
               : name == "%s" ? remainder_signed(a, b)
               : name == "&"  ? bit_and(a, b)
               : name == "|"  ? bit_or(a, b)
                              : bit_xor(a, b);
    }

    Number calculate_named(const Expression &expression)
    {
        std::vector<Number> of;
        for (const Expression &each : expression.of)
            of.push_back(evaluate(each, 0));
        const std::string &name = expression.name;
        if (name == "join")
        {
            Number result = of[0];
            for (size_t at = 1; at < of.size(); ++at)
                result = join(result, of[at]);
            return result;
        }
        if (name == "parity")
            return Number(1, extract(of[0], 0, 8).count_ones() % 2 == 0);
        if (name == "clz")
            return Number(expression.bits, of[0].count_leading_zeros());
        if (name == "ctz")
            return Number(expression.bits, of[0].count_trailing_zeros());
        if (name == "popcount")
            return Number(expression.bits, of[0].count_ones());
        return named(name, expression.bits, of);
    }

    const uint32_t address_bits_;
};

// Executes a text, and compares it with what the code has done: the calls with their arguments
// and with the memory that others can read, and registers and memory in the end.
class TextRun : private TextValues
{
  public:
    TextRun(const TextSubject &text, const Trace &trace, Inputs &inputs)
        : TextValues(text.subject.code.address_bits), text_(text), subject_(text.subject),
          trace_(trace), inputs_(inputs),
          memory_(std::make_shared<Snapshot>(std::make_shared<FirstMemory>(inputs)))
    {
    }

    // Whether an expression had a variable that got no value.
    bool has_gap = false;
    // For each action that gives variables their values, and each time when it was executed, the
    // values of `Action::to`.
    std::map<size_t, std::vector<std::vector<Number>>> given;

    // What is wrong, or nothing.
    std::string run()
    {
        try
        {
            start();
            execute();
        }
        catch (const std::exception &problem)
        {
            return "line " + std::to_string(line_) + ": " + problem.what();
        }
        return "";
    }

  private:
    void start()
    {
        for (const std::string &name : text_.program.parameters)
        {
            const auto found = text_.variables.find(name);
            if (found == text_.variables.end() || !found->second->place)
                continue;
            const Place place = *found->second->place;
            for (size_t at = 0; at < subject_.registers.size(); ++at)
                if (const Place &whole = subject_.registers[at]->place; whole.contains(place))
                    variables_[name] = extract(inputs_.registers[at],
                                               (place.offset - whole.offset) * 8, place.size * 8);
        }
    }

    void execute()
    {
        const std::vector<Action> &actions = text_.program.actions;
        const bool has_end = trace_.next || trace_.has_stopped;
        // The code has a limit, too.
        size_t left = (trace_.visits.size() + 2) * (actions.size() + 1);
        for (size_t at = 0;; ++at)
        {
            if (left-- == 0)
            {
                if (has_end)
                    fail("it does not end");
                return;
            }
            if (at >= actions.size())
                fail("it goes on after the last line");
            const Action &action = actions[at];
            line_ = action.line;
            counts_[line_] += action.is_counted;
            const auto keep = [&]
            {
                std::vector<Number> values;
                for (const Expression &to : action.to)
                    values.push_back(to.kind == Expression::Kind::variable
                                         ? variables_.at(to.name)
                                         : Number(Number::most_bits));
                given[at].push_back(std::move(values));
            };
            switch (action.kind)
            {
            case Action::Kind::nothing:
                break;
            case Action::Kind::assign:
                assign(action);
                keep();
                break;
            case Action::Kind::remember:
                memories_[action.to[0].name] = memory_;
                memory_ = std::make_shared<Snapshot>(memory_);
                break;
            case Action::Kind::call:
            {
                const Outline::Statement &statement = *text_.statements.at(action.line);
                if (statement.kind == Outline::Statement::Kind::obtain)
                {
                    if (!obtain(action, statement, has_end))
                        return;
                    keep();
                    break;
                }
                if (calls_ == trace_.calls.size() && !has_end)
                    return;
                call(action, statement);
                if (statement.places.empty() && !action.to.empty())
                {
                    const Outline::Statement &next = (&statement)[1];
                    if (next.name != action.name + ".result")
                        fail("it has no result");
                    if (!obtain(action, next, has_end))
                        return;
                }
                keep();
                break;
            }
            case Action::Kind::go:
                if (action.values.empty() || evaluate(action.values[0], 1).is_zero())
                    at = action.target - 1;
                break;
            case Action::Kind::out:
                for (const Register &each : subject_.code.registers)
                    if (each.name == action.name)
                        out_[action.name] = evaluate(action.values[0], each.place.size * 8);
                break;
            case Action::Kind::returns:
                if (has_end)
                {
                    end(action);
                    check_counts();
                }
                return;
            case Action::Kind::stop:
                if (has_end && !trace_.has_stopped)
                    fail("it stops");
                if (has_end && calls_ != trace_.calls.size())
                    fail("it stops before a call");
                if (has_end)
                    check_counts();
                return;
            }
        }
    }

    // Each line was executed as often as the ways or the node that it stands for.
    void check_counts()
    {
        std::map<Ways::Way, size_t> ways;
        std::map<uint32_t, size_t> nodes;
        for (const Trace::Visit &visit : trace_.visits)
        {
            ++nodes[visit.block];
            if (visit.way)
                ++ways[{visit.block, *visit.way}];
        }
        std::set<size_t> least, counted;
        for (const Action &action : text_.program.actions)
        {
            if (action.is_least)
                least.insert(action.line);
            if (action.is_counted)
                counted.insert(action.line);
        }
        for (size_t at = 0; at < text_.lines.size(); ++at)
        {
            const TextSubject::LinePlace &place = text_.lines[at];
            if (place.is_start)
            {
                if (!place.ways.empty() || place.node)
                    fail("the first line has ways or a node");
                continue;
            }
            if (place.ways.empty() && !place.node)
            {
                line_ = at + 1;
                if (counted.count(line_) != 0)
                    fail("nobody knows how often it is executed");
                continue;
            }
            size_t count = place.node ? nodes[*place.node] : 0;
            // Nobody knows which one it was when two of them lead to the same place.
            size_t uncertain = 0;
            std::set<Ways::Way> all(place.ways.begin(), place.ways.end());
            if (all.size() != place.ways.size())
                fail("a way is there twice");
            for (const Ways::Way &way : all)
            {
                const auto same = list_same(way);
                const bool has_all =
                    std::all_of(same.begin(), same.end(),
                                [&](const Ways::Way &each) { return all.count(each) != 0; });
                (has_all ? count : uncertain) += ways[has_all ? way : same[0]];
            }
            line_ = at + 1;
            const size_t found = counts_[line_];
            if (least.count(line_) != 0 ? found <= count
                                        : found >= count && found <= count + uncertain)
                continue;
            std::string of;
            for (const Ways::Way &way : place.ways)
                of += " " + std::to_string(way.node) + ":" + std::to_string(int(way.way));
            if (place.node)
                of = " node " + std::to_string(*place.node);
            fail("it is executed " + std::to_string(found) + " times, and not " +
                 std::to_string(count) + " times as in the model:" + of);
        }
    }
    // All ways that lead from the same node to the same place, in their order.
    std::vector<Ways::Way> list_same(const Ways::Way &way) const
    {
        if (way.way == Ways::Way::leaves)
            return {way};
        const std::vector<Block::Target> &targets = subject_.code.blocks[way.node].targets;
        std::vector<Ways::Way> same;
        for (uint32_t at = 0; at < targets.size(); ++at)
            if (targets[at].block == targets.at(way.way).block)
                same.push_back({way.node, at});
        return same;
    }

    void assign(const Action &action)
    {
        std::vector<Number> values;
        for (size_t at = 0; at < action.to.size(); ++at)
            values.push_back(evaluate(action.values[at], action.to[at].bits));
        for (size_t at = 0; at < action.to.size(); ++at)
        {
            const Expression &to = action.to[at];
            if (to.kind == Expression::Kind::variable)
            {
                variables_[to.name] = values[at];
                continue;
            }
            const uint64_t address = address_of(to);
            for (uint32_t byte = 0; byte < to.bits / 8; ++byte)
                memory_->write(shorten(address + byte),
                               uint8_t(extract(values[at], byte * 8, 8).low()));
        }
    }

    // Returns false when the code was not executed for so long.
    bool obtain(const Action &action, const Outline::Statement &statement, bool has_end)
    {
        const std::pair<uint32_t, uint32_t> step(statement.block, statement.step);
        const auto found = trace_.outside.find(step);
        const size_t count = obtained_[step]++;
        if (found == trace_.outside.end() || count >= found->second.size())
        {
            if (!has_end)
                return false;
            fail("the function does not execute " + action.name + " here");
        }
        // A smaller variable gets the lowest bits.
        for (const Expression &to : action.to)
            variables_[to.name] = resize(found->second[count], to.bits);
        return true;
    }

    void call(const Action &action, const Outline::Statement &statement)
    {
        if (calls_ >= trace_.calls.size())
            fail("the function does not call " + action.name + " here");
        const Trace::Called &called = trace_.calls[calls_++];
        if (action.function ? called.target && evaluate(*action.function, 64) != *called.target
                            : action.name != called.name)
            fail("it calls something else");
        const size_t count = called.arguments.size();
        if (action.values.size() < count)
            fail("another number of arguments");
        for (size_t at = 0; at < count; ++at)
            if (const MaybeNumber &expected = called.arguments[at])
                if (const Number value = evaluate(action.values[at], expected->bits());
                    value != *expected)
                    fail("argument " + std::to_string(at + 1) + " of call " +
                         std::to_string(calls_) + " is wrong: 0x" + value.to_text() +
                         " instead of 0x" + expected->to_text());
        check_more({action.values.begin() + ptrdiff_t(count), action.values.end()}, action.has_more,
                   statement.call->more, called.given, calls_ - 1);
        for (const auto &[name, value] : action.others)
            for (const Register &each : subject_.code.registers)
                if (each.name == name)
                    if (const MaybeNumber expected = called.given.read(each.place);
                        expected && evaluate(value, expected->bits()) != *expected)
                        fail("the argument in " + name + " is wrong");
        // What the call gets decides what it can read, and not what the text knows about that.
        // Addresses that the function has from elsewhere do not count.
        for (const Place &place : list_argument_registers(subject_.code, *statement.call))
            if (const MaybeNumber value = called.given.read(place);
                value && inputs_.behaves && inputs_.is_high)
                if (const int64_t distance = to_distance(value->low() - inputs_.stack);
                    is_in_frame(distance) && distance < text_.outline.shown_from)
                    fail("the call gets an address in the frame in " +
                         subject_.code.name_of(place) + ", the stack pointer plus " +
                         std::to_string(distance) + ", and the text shows none");
        compare_memory(*called.before, "before the call");
        // A step of its own can get the result.
        const bool has_result = statement.places.empty() && !action.to.empty();
        if (!has_result && action.to.size() != statement.places.size())
            fail("another number of results");
        for (size_t at = 0; at < statement.places.size(); ++at)
            if (const MaybeNumber value = called.registers.read(statement.places[at]))
                variables_[action.to[at].name] = *value;
        memory_ = std::make_shared<Snapshot>(memory_);
        for (const auto &[address, value] : called.writes)
            memory_->write(address, value);
    }

    // What a register had at the start.
    MaybeNumber read_start(const Place &place) const
    {
        for (size_t at = 0; at < subject_.registers.size(); ++at)
            if (subject_.registers[at]->place == place)
                return inputs_.registers[at];
        return std::nullopt;
    }
    // How many bits of a possible argument the text tells. A parameter stands for the whole
    // register, and so does the value that somebody has given to it, or to a part of it.
    uint32_t find_known_bits(const Expression &value, const Place &place, uint32_t bits) const
    {
        if (value.bits >= bits)
            return bits;
        const std::vector<std::string> &all = text_.program.parameters;
        if (value.kind == Expression::Kind::variable &&
            std::find(all.begin(), all.end(), value.name) != all.end())
            return value.bits;
        const auto fits = [&](uint32_t size)
        {
            return value.kind == Expression::Kind::number
                       ? zero_extend(extract(value.value, 0, size), Number::most_bits) ==
                             value.value
                       : value.bits <= size;
        };
        const std::vector<Fixed> &fixed = subject_.code.fixed;
        for (const Signature::Parameter &each : text_.signature.parameters)
            if (!each.is_guess && each.place && each.place->offset == place.offset &&
                each.place->size * 8 < bits && fits(each.place->size * 8) &&
                std::any_of(fixed.begin(), fixed.end(),
                            [&](const Fixed &given)
                            {
                                return given.kind == Fixed::Kind::place &&
                                       given.place.overlaps(*each.place) &&
                                       !given.place.contains(place);
                            }))
                return each.place->size * 8;
        return bits;
    }
    // The registers in which a function without a type can have arguments. Those that are not
    // in the text have what the caller or one of the calls before this one has left there.
    void check_more(const std::vector<Expression> &values, bool has_more,
                    const std::vector<Place> &places, const RegisterFile &registers, size_t before)
    {
        if (has_more != (values.size() < places.size()) || values.size() > places.size())
            fail("another number of possible arguments");
        for (size_t at = 0; at < places.size(); ++at)
        {
            const MaybeNumber expected = registers.read(places[at]);
            if (!expected)
                continue;
            if (at < values.size())
            {
                const uint32_t bits = find_known_bits(values[at], places[at], expected->bits());
                if (evaluate(values[at], bits) != resize(*expected, bits))
                    fail("possible argument " + std::to_string(at + 1) + " is wrong");
                continue;
            }
            bool is_left = read_start(places[at]) == expected;
            for (size_t call = 0; call < before; ++call)
            {
                // A result has a name, and is given on purpose.
                const Trace::Called &other = trace_.calls[call];
                const bool has_result =
                    std::any_of(other.results.begin(), other.results.end(),
                                [&](const Place &result) { return result.overlaps(places[at]); });
                is_left = is_left || (!has_result && other.registers.read(places[at]) == expected);
            }
            if (!is_left)
                fail("the text does not show what it gives to a function");
        }
    }

    void end(const Action &action)
    {
        if (!trace_.next)
            fail("it returns");
        if (calls_ != trace_.calls.size())
            fail("it returns before a call");
        compare_memory(*trace_.visits.back().memory, "in the end");
        RegisterFile registers(subject_.code.register_bytes);
        for (size_t at = 0; at < subject_.registers.size(); ++at)
            if (const MaybeNumber &value = trace_.visits.back().registers[at])
                registers.write(subject_.registers[at]->place.offset, *value);
        if (action.function && evaluate(*action.function, 64).low() != *trace_.next)
            fail("it jumps elsewhere");
        const std::vector<Place> &results = text_.signature.results;
        if (action.function)
            check_more(action.values, action.has_more, text_.signature.passed, registers, calls_);
        else if (action.values.size() != results.size())
            fail("another number of results");
        for (size_t at = 0; at < results.size() && !action.function; ++at)
            if (const MaybeNumber expected = registers.read(results[at]);
                expected && evaluate(action.values[at], results[at].size * 8) != *expected)
                fail("result " + std::to_string(at + 1) + " is wrong");
        for (const Register &each : subject_.code.registers)
            if (const auto &saved = text_.signature.saved;
                std::find(saved.begin(), saved.end(), each.place) != saved.end())
            {
                const MaybeNumber expected = registers.read(each.place);
                const auto found = out_.find(each.name);
                Number value(each.place.size * 8);
                if (found != out_.end())
                    value = found->second;
                else if (const MaybeNumber start = read_start(each.place))
                    value = *start;
                if (expected && *expected != value)
                    fail("the register " + each.name + " is wrong");
            }
    }

    // Others cannot read the frame, apart from what the function has shown to them. What it
    // keeps there for its caller does not appear in the text.
    void compare_memory(const Snapshot &expected, const std::string &when)
    {
        std::set<uint64_t> places;
        for (const Snapshot *from : {&expected, const_cast<const Snapshot *>(memory_.get())})
            for (const Snapshot *each = from; each; each = each->before().get())
                for (const auto &[address, value] : each->changes())
                    places.insert(address);
        const bool is_end = &expected == trace_.visits.back().memory.get();
        for (uint64_t address : places)
        {
            const int64_t distance = to_distance(shorten(address - inputs_.stack));
            if (expected.read(address) == memory_->read(address))
                continue;
            if (is_in_frame(distance) && (is_end || distance < text_.outline.shown_from ||
                                          expected.read(address) == find_saved(distance)))
                continue;
            fail("memory is wrong " + when + " at the stack pointer plus " +
                 std::to_string(distance) + ": " +
                 std::to_string(memory_->read(address).value_or(0)) + " instead of " +
                 std::to_string(expected.read(address).value_or(0)));
        }
    }
    bool is_in_frame(int64_t distance) const
    {
        return distance < subject_.code.address_bits / 8 && distance >= -0x1000;
    }
    // What a register had at the start, when the text says that the frame keeps it there.
    std::optional<uint8_t> find_saved(int64_t distance) const
    {
        const std::map<int64_t, Place> &saved = text_.outline.saved;
        const auto next = saved.upper_bound(distance);
        if (next == saved.begin())
            return std::nullopt;
        const auto &[start, place] = *std::prev(next);
        for (size_t at = 0; at < subject_.registers.size(); ++at)
            if (const Place &whole = subject_.registers[at]->place;
                whole.contains(place) && distance < start + int64_t(place.size))
                return uint8_t(
                    extract(inputs_.registers[at],
                            (place.offset - whole.offset + uint32_t(distance - start)) * 8, 8)
                        .low());
        return std::nullopt;
    }

    // Expressions.

    Number variable(const std::string &name, uint32_t bits) override
    {
        // Without a value, it can be anything, because it must not decide about anything.
        const auto [found, is_new] = variables_.emplace(name, Number(bits));
        if (is_new)
        {
            has_gap = true;
            std::vector<uint8_t> bytes;
            for (uint32_t at = 0; at < (bits + 7) / 8; ++at)
                bytes.push_back(inputs_.byte("no value for " + name, at));
            found->second = extract(Number::from_bytes(bytes.data(), bytes.size()), 0, bits);
        }
        return found->second;
    }
    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        if (memory.empty())
            return memory_->read(address).value();
        const auto found = memories_.find(memory);
        has_gap |= found == memories_.end();
        return found == memories_.end() ? inputs_.byte("no value for " + memory, address)
                                        : found->second->read(address).value();
    }
    uint64_t locate(const std::string &name) override
    {
        return find_address(name, inputs_.stack, inputs_);
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        return inputs_.named(name, bits, of);
    }

    int64_t to_distance(uint64_t value) const
    {
        return subject_.code.address_bits == 32 ? int64_t(int32_t(uint32_t(value)))
                                                : int64_t(value);
    }

    const TextSubject &text_;
    const Subject &subject_;
    const Trace &trace_;
    Inputs &inputs_;
    std::shared_ptr<Snapshot> memory_;
    std::map<std::string, Number> variables_, out_;
    std::map<std::string, Snapshot::Pointer> memories_;
    std::map<std::pair<uint32_t, uint32_t>, size_t> obtained_;
    size_t calls_ = 0, line_ = 0;
    // How often each line was executed.
    std::map<size_t, size_t> counts_;
};

// Whether variables have their values where the text says so. Compares what the lines of a text
// have given to them with what the instructions have done.
class PlacesOfValues
{
  public:
    PlacesOfValues(const TextSubject &text, const Model &model, const Trace &trace,
                   const Inputs &inputs, const TextRun &run, Texts::Numbers &numbers)
        : text_(text), model_(model), trace_(trace), inputs_(inputs), numbers_(numbers),
          ways_to_(model.nodes.size(), 0)
    {
        for (const ModelNode &node : model.nodes)
            if (node.is_reached)
            {
                std::set<uint32_t> targets;
                for (const ModelEdge &edge : node.edges)
                    targets.insert(edge.target);
                for (uint32_t target : targets)
                    ++ways_to_[target];
            }
        const std::vector<Action> &actions = text.program.actions;
        for (size_t at = 0; at < actions.size(); ++at)
            if (const auto found = run.given.find(at); found != run.given.end())
                find_times(actions[at], found->second);
        for (auto &[name, all] : values_)
            std::stable_sort(all.begin(), all.end(), [](const Value &one, const Value &other)
                             { return one.visit < other.visit; });
    }

    // What is wrong, or nothing.
    std::string run()
    {
        for (const auto &[name, note] : text_.notes)
        {
            std::string problem;
            if (note.kind == Outline::Variable::Kind::parameter)
                problem = check_parameter(name, note);
            if (problem.empty())
                problem = check_ways(name, note);
            if (problem.empty())
                problem = check_statements(name, note);
            if (!problem.empty())
                return "the variable " + name + ": " + problem;
        }
        return "";
    }

  private:
    // What a variable got from a line.
    struct Value
    {
        // Of `Trace::visits`. On a way, it gets the value behind this visit.
        size_t visit = 0;
        bool is_on_way = false;
        // Of the text, as `VariableNote` counts them.
        size_t line = 0;
        Number number;
    };
    // A line belongs to ways or to a node. It was executed once for each visit that fits, unless
    // it is the first line of a loop, or nobody can tell two ways apart.
    void find_times(const Action &action, const std::vector<std::vector<Number>> &given)
    {
        // The first line of a loop is not counted.
        const TextSubject::LinePlace place =
            action.is_counted ? text_.lines[action.line - 1] : TextSubject::LinePlace();
        std::vector<size_t> visits;
        for (size_t at = 0; at < trace_.visits.size(); ++at)
        {
            const Trace::Visit &visit = trace_.visits[at];
            const bool is_way =
                visit.way &&
                std::any_of(place.ways.begin(), place.ways.end(), [&](const Ways::Way &way)
                            { return way.node == visit.block && way.way == *visit.way; });
            if (is_way || (place.node && *place.node == visit.block))
                visits.push_back(at);
        }
        const bool is_known = action.is_counted && visits.size() == given.size();
        for (size_t at = 0; at < action.to.size(); ++at)
        {
            if (action.to[at].kind != Expression::Kind::variable)
                continue;
            if (!is_known)
            {
                ++numbers_.without_time;
                continue;
            }
            // A statement comes behind the way that leads to it.
            const bool has_ways = !place.ways.empty(),
                       is_statement = text_.statements.count(action.line) != 0;
            for (size_t time = 0; time < visits.size(); ++time)
                values_[action.to[at].name].push_back({visits[time] + (has_ways && is_statement),
                                                       has_ways && !is_statement, action.line - 1,
                                                       given[time][at]});
        }
    }

    // A part of a register has no more bytes than the variable.
    static bool is_same(const VariableNote::Source &source, const MaybeNumber &found,
                        const Number &expected)
    {
        return found && found->bits() >= expected.bits() &&
               (source.of == "write" || found->bits() < expected.bits() + 8) &&
               extract(*found, 0, expected.bits()) == expected;
    }
    std::string explain(const VariableNote::Source &source, const MaybeNumber &found,
                        const Number &expected, size_t visit) const
    {
        return source.of + " at " + std::to_string(source.address) + " is " +
               (found ? "0x" + found->to_text() : "unknown") + " and not 0x" + expected.to_text() +
               " in visit " + std::to_string(visit) + ", block " +
               std::to_string(trace_.visits[visit].block);
    }

    // `name`, or `name[4,2]` for two bytes after the first four.
    Place find_place(const std::string &of) const
    {
        const size_t part = of.find('[');
        for (const Register &each : text_.subject.code.registers)
            if (each.name == of.substr(0, part))
            {
                if (part == std::string::npos)
                    return each.place;
                const size_t comma = of.find(',', part);
                return {each.place.offset + uint32_t(std::stoul(of.substr(part + 1))),
                        uint32_t(std::stoul(of.substr(comma + 1)))};
            }
        throw std::runtime_error("there is no register " + of);
    }
    static bool is_of(const VariableNote::Source &source, size_t line)
    {
        return std::find(source.lines.begin(), source.lines.end(), line) != source.lines.end();
    }
    bool is_here(const VariableNote::Source &source, const Trace::Instruction &instruction) const
    {
        return ends_with(source.of, ":returned")
                   ? instruction.has_call && instruction.end == source.address
                   : instruction.address == source.address;
    }
    MaybeNumber read(const VariableNote &note, const VariableNote::Source &source,
                     const Trace::Instruction &instruction) const
    {
        if (source.of != "write")
            return instruction.registers.read(
                find_place(source.of.substr(0, source.of.rfind(':'))));
        // A variable that stands for a register, too, can have no place.
        const std::optional<uint64_t> address =
            note.slot ? std::optional((inputs_.stack + uint64_t(*note.slot)) &
                                      mask_of(text_.subject.code.address_bits))
                      : std::nullopt;
        for (auto store = instruction.stores.rbegin(); store != instruction.stores.rend(); ++store)
            if (!address || store->first == *address)
                return store->second;
        return std::nullopt;
    }
    static bool ends_with(const std::string &text, const std::string &end)
    {
        return text.size() >= end.size() &&
               text.compare(text.size() - end.size(), end.size(), end) == 0;
    }

    void count(const VariableNote::Source &source)
    {
        ++(source.of == "write"                       ? numbers_.stored
           : ends_with(source.of, ":returned")        ? numbers_.returned
           : source.of.find(':') == std::string::npos ? numbers_.given
                                                      : numbers_.in_register);
    }

    std::string check_parameter(const std::string &name, const VariableNote &note)
    {
        const std::optional<Place> place = find_parameter(name);
        if (place.has_value() == note.sources.empty())
            return "nobody knows whether it is in a register";
        for (const VariableNote::Source &source : note.sources)
        {
            if (source.address != text_.subject.code.start ||
                source.of.find(':') != std::string::npos)
                return "the caller does not give it at " + std::to_string(source.address);
            if (find_place(source.of).offset != place->offset ||
                find_place(source.of).size != place->size)
                return source.of + " is another register";
            count(source);
        }
        return "";
    }
    // The register of a parameter, or nothing for one in the frame.
    std::optional<Place> find_parameter(const std::string &name) const
    {
        if (const auto found = text_.variables.find(name); found != text_.variables.end())
            return found->second->place;
        // Only the first line has it.
        const std::vector<std::string> &names = text_.program.parameters;
        const Signature::Parameter &parameter = text_.signature.parameters.at(
            size_t(std::find(names.begin(), names.end(), name) - names.begin()));
        if (!parameter.place)
            return std::nullopt;
        // Somebody can have chosen a value for a part of it.
        uint32_t size = parameter.bits / 8;
        for (const Fixed &fixed : text_.subject.code.fixed)
            if (parameter.is_guess && fixed.kind == Fixed::Kind::place &&
                fixed.place.offset == parameter.place->offset)
                size = std::min(size, fixed.size());
        return Place{parameter.place->offset, size};
    }

    // On a way, it gets its value from the last place, as long as there is only one way from
    // there.
    std::string check_ways(const std::string &name, const VariableNote &note)
    {
        for (const Value &value : values_[name])
        {
            if (!value.is_on_way)
                continue;
            const std::optional<std::string> problem = look_back(note, value, value.visit);
            if (!problem)
                ++numbers_.without_place;
            bool is_right = !problem || problem->empty();
            // The line can also stand for other ways behind this one, which nothing else leads to.
            size_t visit = value.visit + 1;
            for (; !is_right && visit < trace_.visits.size() && ways_to_[block_of(visit)] == 1;
                 ++visit)
                is_right = look_back(note, value, visit) == std::string();
            if (is_right)
                continue;
            if (visit < trace_.visits.size())
                return *problem;
            // Execution was stopped before.
            ++numbers_.without_place;
        }
        return "";
    }
    // Whether it has its value at the last place before the end of a visit. Nothing when there is
    // none, an empty text when it is so, and otherwise what is wrong.
    std::optional<std::string> look_back(const VariableNote &note, const Value &value, size_t from)
    {
        auto next =
            std::find_if(trace_.instructions.rbegin(), trace_.instructions.rend(),
                         [&](const Trace::Instruction &each) { return each.first <= from; });
        for (size_t visit = from;; --visit)
        {
            for (; next != trace_.instructions.rend() && next->last >= visit; ++next)
            {
                std::optional<std::string> problem;
                for (const VariableNote::Source &each : note.sources)
                {
                    if (!is_of(each, value.line) || !is_here(each, *next))
                        continue;
                    const MaybeNumber found = read(note, each, *next);
                    if (is_same(each, found, value.number))
                    {
                        count(each);
                        ++numbers_.on_way;
                        return "";
                    }
                    problem = explain(each, found, value.number, value.visit);
                }
                if (problem)
                    return problem;
            }
            if (visit == 0 || ways_to_[trace_.visits[visit].block] != 1)
                return std::nullopt;
        }
    }

    // A line that is not on a way gives a value that stays the same until execution comes to
    // whatever its parts depend on. When the block of the line comes before the instruction on
    // every way, each execution of the instruction calculates what the line has given the last
    // time. When it comes behind it on every way, the line gives what the instruction has
    // calculated the last time. Otherwise, there can be executions of one without the other.
    std::string check_statements(const std::string &name, const VariableNote &note)
    {
        std::map<size_t, std::vector<const Value *>> by_line;
        for (const Value &each : values_[name])
            if (!each.is_on_way && each.visit < trace_.visits.size())
                by_line[each.line].push_back(&each);
        for (const auto &[line, all] : by_line)
            for (const VariableNote::Source &source : note.sources)
                if (is_of(source, line))
                    if (const std::string problem = check_statement(all, note, source);
                        !problem.empty())
                        return "line " + std::to_string(line + 1) + ": " + problem;
        return "";
    }
    // All of one line, in the order of time.
    std::string check_statement(const std::vector<const Value *> &values, const VariableNote &note,
                                const VariableNote::Source &source)
    {
        std::map<uint32_t, std::string> problems;
        const auto compare = [&](const Value &value, const Trace::Instruction &instruction)
        {
            const MaybeNumber found = read(note, source, instruction);
            if (is_same(source, found, value.number))
                count(source);
            else
                problems.emplace(block_of(instruction.last),
                                 explain(source, found, value.number, value.visit));
        };
        std::vector<const Trace::Instruction *> executed;
        for (const Trace::Instruction &each : trace_.instructions)
            if (is_here(source, each) && each.last < trace_.visits.size())
                executed.push_back(&each);
        size_t next = 0;
        for (const Trace::Instruction *each : executed)
        {
            for (; next < values.size() && values[next]->visit <= each->last; ++next)
                ;
            if (next != 0 && comes_before(block_of(values[next - 1]->visit), block_of(each->last)))
                compare(*values[next - 1], *each);
        }
        next = 0;
        for (const Value *each : values)
        {
            for (; next < executed.size() && executed[next]->last <= each->visit; ++next)
                ;
            if (next != 0 &&
                comes_before(block_of(executed[next - 1]->last), block_of(each->visit)))
                compare(*each, *executed[next - 1]);
        }
        // A block can have copies in which the instruction does something else, and the text does
        // not tell in which ones.
        return problems.empty() || is_elsewhere(source, problems) ? "" : problems.begin()->second;
    }
    uint32_t block_of(size_t visit) const { return trace_.visits[visit].block; }
    // Whether every way to a block goes through another one.
    bool comes_before(uint32_t one, uint32_t other) const
    {
        for (; other != ModelNode::none; other = model_.nodes[other].dominator)
            if (other == one)
                return true;
        return false;
    }
    // Whether another block has the instruction, too.
    bool is_elsewhere(const VariableNote::Source &source,
                      const std::map<uint32_t, std::string> &but) const
    {
        const std::vector<Block> &blocks = text_.subject.code.blocks;
        for (uint32_t number = 0; number < blocks.size(); ++number)
            for (const Mark &mark : blocks[number].marks)
                if (but.count(number) == 0 &&
                    (ends_with(source.of, ":returned") ? mark.address + mark.size == source.address
                                                       : mark.address == source.address))
                    return true;
        return false;
    }

    const TextSubject &text_;
    const Model &model_;
    const Trace &trace_;
    const Inputs &inputs_;
    Texts::Numbers &numbers_;
    // From how many blocks execution can come to each one.
    std::vector<size_t> ways_to_;
    // In the order of time.
    std::map<std::string, std::vector<Value>> values_;
};

inline void Texts::compare(const Trace &trace, Inputs &inputs, const std::string &run,
                           const Model &model)
{
    for (std::unique_ptr<TextSubject> &each : all_)
    {
        if (!each)
            continue;
        ++numbers_.runs;
        TextRun text(*each, trace, inputs);
        std::string problem = text.run();
        if (problem.empty())
            problem = PlacesOfValues(*each, model, trace, inputs, text, numbers_).run();
        if (problem.empty() && also)
            problem = also(*each, trace, inputs);
        numbers_.gaps += text.has_gap;
        if (!problem.empty())
        {
            check(false, name_ + ", " + run + ", text: " + problem + "\n" + each->text);
            // Once is enough.
            each.reset();
        }
    }
}
} // namespace symbolic_tests
