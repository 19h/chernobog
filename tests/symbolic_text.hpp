#pragma once
#include "symbolic/print/tidy.hpp"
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
        stop
    };
    Kind kind = Kind::stop;
    // Variables and places in memory.
    std::vector<Expression> to;
    std::vector<Expression> values;
    // Of a call: what other registers have, by their names.
    std::vector<std::pair<std::string, Expression>> others;
    size_t target = 0;
    // What is called, or where the function goes in the end. The last one is an address.
    std::string name;
    std::optional<Expression> function;
    size_t line = 0;
};

class TextReader
{
  public:
    explicit TextReader(const std::string &text, uint32_t address_bits = 64)
        : text_(text), address_bits_(address_bits)
    {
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
        while (at_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[at_])))
            ++at_;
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
    bool is_next(const std::string &symbol)
    {
        skip_spaces();
        return text_.compare(at_, symbol.size(), symbol) == 0;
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

    void read_header()
    {
        if (!take_word("void"))
            do
                if (!find_size(read_word()))
                    fail("a type is missing");
            while (take(","));
        // The name can have any letters.
        at_ = std::min(text_.find('('), text_.size());
        expect("(");
        while (!take(")"))
        {
            if (!parameters.empty())
                expect(",");
            const std::optional<uint32_t> size = find_size(read_word());
            if (!size)
                fail("a type is missing");
            parameters.push_back(read_word());
            declare(parameters.back(), *size);
        }
        expect("{");
    }
    void declare(const std::string &name, uint32_t size)
    {
        if (!sizes.emplace(name, size).second)
            fail(name + " is declared twice");
    }

    Action &add(Action::Kind kind)
    {
        Action &action = actions.emplace_back();
        action.kind = kind;
        action.line = 1 + size_t(std::count(text_.begin(), text_.begin() + ptrdiff_t(at_), '\n'));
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
            return expect(";");
        }
        if (take_word("goto"))
        {
            const size_t go = add_go();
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
                return;
            }
            // A declaration has a name after the type.
            if (const std::optional<uint32_t> size = find_size(word);
                size && at_ < text_.size() && text_[at_] == ' ')
            {
                do
                    declare(read_word(), *size);
                while (take(","));
                return expect(";");
            }
            at_ = start;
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
                action.to.push_back(read_single());
                if (action.to.back().kind != Expression::Kind::variable &&
                    action.to.back().kind != Expression::Kind::load)
                    fail("this cannot get a value");
            } while (take(","));
            expect("=");
        }
        action.line = 1 + size_t(std::count(text_.begin(), text_.begin() + ptrdiff_t(start), '\n'));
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
        if (is_next("(*"))
            return true;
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
            action.name = read_word();
        expect("(");
        while (!take(")"))
        {
            if (!action.values.empty() || !action.others.empty())
                expect(",");
            if (const std::string name = look_at_word();
                !name.empty() && text_.compare(at_ + name.size(), 1, ":") == 0)
            {
                at_ += name.size() + 1;
                action.others.emplace_back(name, read_expression());
            }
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
            const size_t go = add_go({invert(read_condition())});
            actions[go].target = start;
            expect(")");
            expect(";");
        }
        else
        {
            std::vector<Action> step;
            expect("(");
            if (kind == "for")
                read_assignment();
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

    static Expression invert(Expression value)
    {
        Expression result;
        result.kind = Expression::Kind::prefix;
        result.name = "!";
        result.bits = 1;
        result.of = {std::move(value)};
        return result;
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
        if (take("&"))
        {
            Expression result;
            result.kind = Expression::Kind::address;
            result.name = read_word();
            result.bits = address_bits_;
            return result;
        }
        return read_single();
    }

    Expression read_single()
    {
        Expression result;
        if (take("("))
        {
            result = read_expression();
            expect(")");
            return result;
        }
        std::string word = read_word();
        if (word[0] >= '0' && word[0] <= '9')
        {
            const bool is_hexadecimal = word.compare(0, 2, "0x") == 0;
            result.value = is_hexadecimal ? Number::from_text(Number::most_bits, word.substr(2))
                                          : Number(Number::most_bits, std::stoull(word));
            return result;
        }
        if (word == "true" || word == "false")
        {
            result.bits = 1;
            result.value = Number(Number::most_bits, word == "true");
            return result;
        }
        if (const size_t point = word.rfind('.'); point != std::string::npos && is_next("["))
        {
            result.name = word.substr(0, point);
            if (sizes.count(result.name) == 0 || sizes.at(result.name) != 0)
                fail(result.name + " is no memory");
            word.erase(0, point + 1);
        }
        const std::optional<uint32_t> size = find_size(word);
        if (size && *size != 0 && take("["))
        {
            result.kind = Expression::Kind::load;
            result.bits = *size;
            result.of = {read_expression()};
            expect("]");
            return result;
        }
        const std::optional<uint32_t> signed_size = find_size(word, 's');
        if ((size || signed_size) && take("("))
        {
            result.kind = size ? Expression::Kind::cast : Expression::Kind::cast_signed;
            result.bits = size ? *size : *signed_size;
            result.of = {read_expression()};
            expect(")");
            if (signed_size && (result.of[0].bits == 0 || result.of[0].bits > result.bits))
                fail("an extension to fewer bits");
            return result;
        }
        if (at_ < text_.size() && (text_[at_] == '<' || text_[at_] == '('))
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
            return result;
        }
        const auto found = sizes.find(word);
        if (found == sizes.end())
            fail(word + " is not declared");
        result.kind = Expression::Kind::variable;
        result.name = word;
        result.bits = found->second;
        return result;
    }

    const std::string &text_;
    const uint32_t address_bits_;
    size_t at_ = 0;
    std::map<std::string, size_t> labels_;
    std::vector<std::pair<size_t, std::string>> open_labels_;
    std::vector<Loop> loops_;
};

// What the text of a function has to do with the function, besides what it says.
struct TextSubject
{
    TextSubject(const Subject &function, Outline &&made, const Signature &its_signature,
                const std::string &written_text, const Text &written)
        : subject(function), outline(std::move(made)), signature(its_signature), text(written_text),
          program(text)
    {
        for (const Outline::Variable &each : outline.variables)
            for (const auto &[name, term] : written.variables)
                if (term == each.term)
                    variables.emplace(name, &each);
        for (size_t at = 0; at < written.lines.size(); ++at)
            if (const auto &place = written.lines[at].statement)
                statements[at + 1] = &outline.nodes[place->first].statements[place->second];
    }

    const Subject &subject;
    Outline outline;
    Signature signature;
    std::string text;
    TextReader program;
    std::map<std::string, const Outline::Variable *> variables;
    // By the number of the line. They tell which registers have the results of a call, and which
    // step gets something from elsewhere.
    std::map<size_t, const Outline::Statement *> statements;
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
    for (const Register *each : list_large_registers(code))
        if (!each->is_temporary && each->place.offset != code.stack_pointer &&
            std::find(signature.saved.begin(), signature.saved.end(), each->place) ==
                signature.saved.end() &&
            (has_all_results ? each->place.size <= 64 : each->name == (is_random ? "r0" : "rax")))
            signature.results.push_back(each->place);
    return signature;
}

// The text of a model, in both ways. The model can have more assumptions afterwards.
class Texts
{
  public:
    struct Numbers
    {
        std::atomic<size_t> texts{0}, lines{0}, jumps{0}, runs{0}, older_memories{0}, gaps{0};
    };

    Texts(const Subject &subject, Model &model, std::string name, Numbers &numbers)
        : name_(std::move(name)), numbers_(numbers)
    {
        for (const bool has_all_results : {false, true})
        {
            const Signature signature = make_signature(subject.code, has_all_results);
            Outline outline = make_outline(model, signature);
            tidy(outline);
            const Text text = write_text(subject.code, outline, signature, Names());
            const std::string written = to_text(text);
            ++numbers_.texts;
            numbers_.lines += text.lines.size();
            numbers_.jumps += text.jumps;
            numbers_.older_memories += outline.older_memories;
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
    }

    void compare(const Trace &trace, Inputs &inputs, const std::string &run);

    static std::string write(const Code &code, Model &model, const Signature &signature)
    {
        Outline outline = make_outline(model, signature);
        tidy(outline);
        return to_text(write_text(code, outline, signature, Names()));
    }

  private:
    std::string name_;
    Numbers &numbers_;
    std::vector<std::unique_ptr<TextSubject>> all_;
};

inline void print(const Texts::Numbers &numbers)
{
    std::printf("%zu texts with %zu lines and %zu jumps, %zu with memory as it was before; %zu "
                "runs, %zu of them with a variable that has no value\n",
                numbers.texts.load(), numbers.lines.load(), numbers.jumps.load(),
                numbers.older_memories.load(), numbers.runs.load(), numbers.gaps.load());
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
        return is_negative ? negate(result) : result;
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
            switch (action.kind)
            {
            case Action::Kind::assign:
                assign(action);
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
                    break;
                }
                if (calls_ == trace_.calls.size() && !has_end)
                    return;
                call(action, statement);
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
                    end(action);
                return;
            case Action::Kind::stop:
                if (has_end && !trace_.has_stopped)
                    fail("it stops");
                if (has_end && calls_ != trace_.calls.size())
                    fail("it stops before a call");
                return;
            }
        }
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
        if (action.values.size() != called.arguments.size())
            fail("another number of arguments");
        for (size_t at = 0; at < action.values.size(); ++at)
            if (const MaybeNumber &expected = called.arguments[at];
                expected && evaluate(action.values[at], expected->bits()) != *expected)
                fail("argument " + std::to_string(at + 1) + " is wrong");
        for (const auto &[name, value] : action.others)
            for (const Register &each : subject_.code.registers)
                if (each.name == name)
                    if (const MaybeNumber expected = called.given.read(each.place);
                        expected && evaluate(value, expected->bits()) != *expected)
                        fail("the argument in " + name + " is wrong");
        // What the call gets decides what it can read, and not what the text knows about that.
        // Addresses that the function has from elsewhere do not count.
        for (const Place &place : list_argument_registers(subject_.code, *statement.call))
            if (const MaybeNumber value = called.given.read(place); value && inputs_.behaves)
                if (const int64_t distance = to_distance(value->low() - inputs_.stack);
                    is_in_frame(distance) && distance < text_.outline.shown_from)
                    fail("the call gets an address in the frame, and the text shows none");
        compare_memory(*called.before, "before the call");
        if (action.to.size() != statement.places.size())
            fail("another number of results");
        for (size_t at = 0; at < action.to.size(); ++at)
            if (const MaybeNumber value = called.registers.read(statement.places[at]))
                variables_[action.to[at].name] = *value;
        memory_ = std::make_shared<Snapshot>(memory_);
        for (const auto &[address, value] : called.writes)
            memory_->write(address, value);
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
        // A jump to another function has the results behind its name.
        if (action.function && evaluate(*action.function, 64).low() != *trace_.next)
            fail("it jumps elsewhere");
        const std::vector<Place> &results = text_.signature.results;
        if (action.values.size() < results.size())
            fail("results are missing");
        for (size_t at = 0; at < results.size(); ++at)
            if (const MaybeNumber expected = registers.read(results[at]);
                expected && evaluate(action.values[at], results[at].size * 8) != *expected)
                fail("result " + std::to_string(at + 1) + " is wrong");
        if (action.function || !action.name.empty())
            return;
        for (const Register &each : subject_.code.registers)
            if (const auto &saved = text_.signature.saved;
                std::find(saved.begin(), saved.end(), each.place) != saved.end())
            {
                const MaybeNumber expected = registers.read(each.place);
                const auto found = out_.find(each.name);
                Number value(each.place.size * 8);
                if (found != out_.end())
                    value = found->second;
                else
                    for (size_t at = 0; at < subject_.registers.size(); ++at)
                        if (subject_.registers[at]->place == each.place)
                            value = inputs_.registers[at];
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
};

inline void Texts::compare(const Trace &trace, Inputs &inputs, const std::string &run)
{
    for (std::unique_ptr<TextSubject> &each : all_)
    {
        if (!each)
            continue;
        ++numbers_.runs;
        TextRun text(*each, trace, inputs);
        const std::string problem = text.run();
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
