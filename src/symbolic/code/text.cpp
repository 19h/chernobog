#include "text.hpp"
#include <algorithm>
#include <cstdio>
#include <sstream>
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
constexpr const char *kinds[] = {"function", "system", "instruction"};
constexpr const char *first_line = "chernobog code 1";
// Of constant memory.
constexpr size_t bytes_of_line = 32;

// Names have no spaces in a line: they and "%" are written as "%" with two digits.
std::string escape(const std::string &name)
{
    if (name.empty())
        return "%";
    std::string text;
    for (const char letter : name)
    {
        const auto code = static_cast<unsigned char>(letter);
        if (code > ' ' && code != '%' && code != 0x7f)
        {
            text.push_back(letter);
            continue;
        }
        char digits[4];
        std::snprintf(digits, sizeof digits, "%%%02x", unsigned(code));
        text += digits;
    }
    return text;
}

class Writer
{
  public:
    explicit Writer(const Code &code) : code_(code) {}

    std::string run()
    {
        line(first_line);
        line("name", escape(code_.name));
        line("architecture", escape(code_.architecture), code_.address_bits);
        if (code_.is_fixed)
            line("fixed");
        line("start", hex(code_.start));
        line("stack", code_.stack_pointer);
        line("registers", code_.register_bytes);
        for (const Register &found : code_.registers)
            line(found.is_temporary ? "temporary" : "register", found.place.offset,
                 found.place.size, escape(found.name));
        for (const Constant &constant : code_.constants)
            write_constant(constant);
        for (size_t at = 0; at < code_.blocks.size(); ++at)
        {
            line("block", at);
            write_block(code_.blocks[at]);
        }
        return text_.str();
    }

  private:
    static std::string hex(uint64_t value) { return Number(64, value).to_text(); }

    template <typename... Parts> void line(const Parts &...parts)
    {
        const char *between = "";
        ((text_ << between << parts, between = " "), ...);
        text_ << '\n';
    }

    void write_constant(const Constant &constant)
    {
        constexpr const char *digits = "0123456789abcdef";
        for (size_t from = 0; from < constant.bytes.size(); from += bytes_of_line)
        {
            std::string bytes;
            for (size_t at = from; at < std::min(from + bytes_of_line, constant.bytes.size()); ++at)
            {
                bytes.push_back(digits[constant.bytes[at] >> 4]);
                bytes.push_back(digits[constant.bytes[at] & 15]);
            }
            line("constant", hex(constant.address + from), bytes);
        }
        for (const auto &[at, target] : constant.pointers)
            line("pointer", hex(constant.address + at), hex(target));
    }

    void write_block(const Block &block)
    {
        auto mark = block.marks.begin();
        for (size_t at = 0; at <= block.steps.size(); ++at)
        {
            for (; mark != block.marks.end() && mark->first == at; ++mark)
                line("at", hex(mark->address), mark->size);
            if (at < block.steps.size())
                write_step(at, block.steps[at]);
        }
        text_ << name_of(block.end);
        if (block.value != Step::none)
            text_ << " %" << block.value;
        text_ << (block.has_all_targets ? " complete\n" : "\n");
        for (const Block::Target &target : block.targets)
        {
            text_ << (target.is_impossible ? "never " : "to ") << target.block;
            for (uint64_t value : target.values)
                text_ << ' ' << hex(value);
            text_ << '\n';
        }
    }

    void write_step(size_t at, const Step &step)
    {
        text_ << '%' << at << ' ' << name_of(step.op);
        if (step.bits)
            text_ << ' ' << step.bits;
        for (uint32_t operand : step.of)
            if (operand != Step::none)
                text_ << " %" << operand;
        switch (step.op)
        {
        case Op::number:
            text_ << ' ' << code_.number_of(step).to_text();
            break;
        case Op::address:
            text_ << ' ' << hex(step.value);
            break;
        case Op::read:
        case Op::extract:
        case Op::write:
            text_ << ' ' << step.value;
            break;
        case Op::named:
        case Op::outside:
        {
            const Named &named = code_.names[size_t(step.value)];
            text_ << ' ' << escape(named.name);
            for (uint32_t operand : named.of)
                text_ << " %" << operand;
            break;
        }
        case Op::call:
            write_call(code_.calls[size_t(step.value)]);
            break;
        default:
            break;
        }
        text_ << '\n';
    }

    void write_call(const Call &call)
    {
        text_ << ' ' << kinds[size_t(call.kind)] << ' ' << escape(call.name);
        if (call.target != Step::none)
            text_ << " %" << call.target;
        for (const Call::Argument &argument : call.arguments)
            text_ << " argument %" << argument.value << ' ' << escape(argument.name);
        for (const Place &place : call.more)
            text_ << " more " << place.offset << ' ' << place.size;
        for (const Place &place : call.results)
            text_ << " result " << place.offset << ' ' << place.size;
        for (const Place &place : call.spoiled)
            text_ << " spoiled " << place.offset << ' ' << place.size;
        if (!call.reads_memory)
            text_ << " reads-nothing";
        if (!call.writes_memory)
            text_ << " writes-nothing";
        if (!call.returns)
            text_ << " no-return";
    }

    const Code &code_;
    std::ostringstream text_;
};

class Parser
{
  public:
    explicit Parser(const std::string &text) : text_(text) {}

    Code run()
    {
        try
        {
            read_all();
            check_code(code_);
        }
        catch (const std::invalid_argument &error)
        {
            throw std::invalid_argument("line " + std::to_string(number_) + ": " + error.what());
        }
        return std::move(code_);
    }

  private:
    [[noreturn]] static void refuse(const std::string &what) { throw std::invalid_argument(what); }

    bool next_line()
    {
        if (begin_ >= text_.size())
            return false;
        const size_t end = std::min(text_.find('\n', begin_), text_.size());
        words_.clear();
        std::istringstream line(text_.substr(begin_, end - begin_));
        for (std::string word; line >> word;)
            words_.push_back(std::move(word));
        begin_ = end + 1;
        at_ = 0;
        ++number_;
        return true;
    }

    bool has_word() const { return at_ < words_.size(); }
    const std::string &word()
    {
        if (!has_word())
            refuse("something is missing at the end");
        return words_[at_++];
    }
    uint64_t decimal()
    {
        const std::string &text = word();
        if (text.empty() || text.size() > 18 ||
            text.find_first_not_of("0123456789") != std::string::npos)
            refuse("\"" + text + "\" is not a number");
        return std::stoull(text);
    }
    uint32_t small()
    {
        const uint64_t value = decimal();
        if (value > 0xffffffff)
            refuse("a number is too large");
        return uint32_t(value);
    }
    uint64_t hex() { return Number::from_text(64, word()).low(); }
    std::string name()
    {
        const std::string text = word();
        if (text == "%")
            return "";
        std::string result;
        for (size_t at = 0; at < text.size(); ++at)
        {
            if (text[at] != '%')
            {
                result.push_back(text[at]);
                continue;
            }
            result.push_back(char(Number::from_text(8, text.substr(at + 1, 2)).low()));
            at += 2;
        }
        return result;
    }
    // Whether another operand comes, which begins with "%".
    bool has_operand() const
    {
        return has_word() && words_[at_].size() > 1 && words_[at_][0] == '%';
    }
    uint32_t operand()
    {
        if (!has_operand())
            refuse("an operand is missing");
        words_[at_].erase(0, 1);
        return small();
    }
    Place place()
    {
        const uint32_t offset = small();
        return {offset, small()};
    }

    void read_all()
    {
        if (!next_line() || text_.compare(0, begin_ - 1, first_line) != 0)
            refuse("this is not code of chernobog, or of another version");
        while (next_line())
        {
            if (!has_word())
                continue;
            read_line();
            if (has_word())
                refuse("\"" + words_[at_] + "\" is too much");
        }
    }

    Block &block()
    {
        if (code_.blocks.empty())
            refuse("this belongs to a block");
        return code_.blocks.back();
    }

    void read_line()
    {
        const std::string kind = word();
        if (kind[0] == '%')
            read_step(kind);
        else if (kind == "name")
            code_.name = name();
        else if (kind == "architecture")
        {
            code_.architecture = name();
            code_.address_bits = small();
        }
        else if (kind == "fixed")
            code_.is_fixed = true;
        else if (kind == "start")
            code_.start = hex();
        else if (kind == "stack")
            code_.stack_pointer = small();
        else if (kind == "registers")
            code_.register_bytes = small();
        else if (kind == "register" || kind == "temporary")
        {
            const Place found = place();
            code_.registers.push_back({found, name(), kind == "temporary"});
        }
        else if (kind == "constant")
            read_constant_bytes();
        else if (kind == "pointer")
        {
            const uint64_t address = hex();
            if (code_.constants.empty() || address < code_.constants.back().address ||
                address >= code_.constants.back().end())
                refuse("this belongs to constant memory");
            const uint64_t at = address - code_.constants.back().address;
            code_.constants.back().pointers[uint32_t(at)] = hex();
        }
        else if (kind == "block")
        {
            if (small() != code_.blocks.size())
                refuse("blocks must be in their order");
            code_.blocks.emplace_back();
        }
        else if (kind == "at")
        {
            Mark mark;
            mark.address = hex();
            mark.size = small();
            mark.first = uint32_t(block().steps.size());
            block().marks.push_back(mark);
        }
        else if (kind == "to" || kind == "never")
        {
            Block::Target target;
            target.is_impossible = kind == "never";
            target.block = small();
            while (has_word())
                target.values.push_back(hex());
            block().targets.push_back(std::move(target));
        }
        else
            read_end(kind);
    }

    // A line that begins where the last one ended goes on with it.
    void read_constant_bytes()
    {
        const uint64_t address = hex();
        const std::string &digits = word();
        if (digits.size() % 2 != 0)
            refuse("a byte needs two digits");
        if (code_.constants.empty() || code_.constants.back().end() != address)
            code_.constants.push_back({address, {}, {}});
        for (size_t at = 0; at < digits.size(); at += 2)
            code_.constants.back().bytes.push_back(
                uint8_t(Number::from_text(8, digits.substr(at, 2)).low()));
    }

    void read_end(const std::string &kind)
    {
        for (const auto end : {Block::End::go, Block::End::branch, Block::End::table,
                               Block::End::computed, Block::End::stop})
            if (kind == name_of(end))
            {
                block().end = end;
                if (has_operand())
                    block().value = operand();
                if (has_word() && words_[at_] == "complete")
                {
                    ++at_;
                    block().has_all_targets = true;
                }
                return;
            }
        refuse("\"" + kind + "\" is unknown");
    }

    void read_step(const std::string &label)
    {
        if (label != "%" + std::to_string(block().steps.size()))
            refuse("steps must be in their order");
        const std::string &kind = word();
        const std::optional<Op> op = find_op(kind);
        if (!op)
            refuse("\"" + kind + "\" is unknown");
        Step step;
        step.op = *op;
        if (*op < Op::write)
        {
            const uint32_t bits = small();
            if (bits < 1 || bits > Number::most_bits)
                refuse("a result needs 1 to 512 bits");
            step.bits = uint16_t(bits);
        }
        for (size_t at = 0; at < count_operands(*op); ++at)
            step.of[at] = operand();
        switch (*op)
        {
        case Op::number:
        {
            const Number value = Number::from_text(step.bits, word());
            step.value = value.low();
            if (step.bits > 64)
            {
                step.value = code_.numbers.size();
                code_.numbers.push_back(value);
            }
            break;
        }
        case Op::address:
            step.value = hex();
            break;
        case Op::read:
        case Op::extract:
        case Op::write:
            step.value = decimal();
            break;
        case Op::named:
        case Op::outside:
        {
            Named named;
            named.name = name();
            while (has_word())
                named.of.push_back(operand());
            step.value = code_.names.size();
            code_.names.push_back(std::move(named));
            break;
        }
        case Op::call:
            step.value = code_.calls.size();
            code_.calls.push_back(read_call());
            break;
        default:
            break;
        }
        block().steps.push_back(step);
    }

    Call read_call()
    {
        Call call;
        const std::string kind = word();
        const auto found = std::find(std::begin(kinds), std::end(kinds), kind);
        if (found == std::end(kinds))
            refuse("\"" + kind + "\" is unknown");
        call.kind = Call::Kind(found - std::begin(kinds));
        call.name = name();
        if (has_operand())
            call.target = operand();
        while (has_word())
        {
            const std::string what = word();
            if (what == "argument")
            {
                const uint32_t value = operand();
                call.arguments.push_back({value, name()});
            }
            else if (what == "more")
                call.more.push_back(place());
            else if (what == "result")
                call.results.push_back(place());
            else if (what == "spoiled")
                call.spoiled.push_back(place());
            else if (what == "reads-nothing")
                call.reads_memory = false;
            else if (what == "writes-nothing")
                call.writes_memory = false;
            else if (what == "no-return")
                call.returns = false;
            else
                refuse("\"" + what + "\" is unknown");
        }
        return call;
    }

    const std::string &text_;
    size_t begin_ = 0, number_ = 0, at_ = 0;
    std::vector<std::string> words_;
    Code code_;
};
} // namespace

std::string to_text(const Code &code) { return Writer(code).run(); }

Code parse_code(const std::string &text) { return Parser(text).run(); }
} // namespace chernobog::symbolic
