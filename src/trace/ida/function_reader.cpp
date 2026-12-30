#include "function_reader.hpp"
#include "conditions.hpp"
#include "instructions.hpp"
#include "pseudocode.hpp"
#include "../../common/warn_off.h"
#include <bytes.hpp>
#include <frame.hpp>
#include <funcs.hpp>
#include <ida.hpp>
#include <idp.hpp>
#include <segment.hpp>
#include <typeinf.hpp>
#include "../../common/warn_on.h"
#include <algorithm>
#include <map>
#include <set>

namespace chernobog::trace::ida
{
namespace
{
constexpr uint32_t no_line = UINT32_MAX;
// Longer values are no numbers.
constexpr size_t widest_number = 8;
// Characters of a label.
constexpr size_t longest_label = 40;

NumberLook look_of(const tinfo_t &type)
{
    NumberLook look;
    if (type.is_ptr_or_array() || type.is_func())
        look.kind = NumberLook::Kind::address;
    else if (type.is_floating())
        look.kind = NumberLook::Kind::floating;
    else
    {
        look.is_signed = type.is_signed();
        if (type.is_char() || type.is_uchar())
            look.kind = NumberLook::Kind::character;
    }
    return look;
}

bool can_be_number(const tinfo_t &type)
{
    const size_t size = type.get_size();
    return type.is_scalar() && !type.is_void() && size && size <= widest_number;
}

const cexpr_t &without_casts(const cexpr_t &expression)
{
    const cexpr_t *inside = &expression;
    while (inside->op == cot_cast)
        inside = inside->x;
    return *inside;
}

bool is_memory(ctype_t type)
{
    return type == cot_obj || type == cot_ptr || type == cot_idx || type == cot_memptr ||
           type == cot_memref;
}

bool is_step(ctype_t type)
{
    return type == cot_preinc || type == cot_predec || type == cot_postinc || type == cot_postdec;
}

// Whether a line tells the value of an expression, whatever the program does.
bool is_constant(const cexpr_t &expression)
{
    const cexpr_t &inside = without_casts(expression);
    if (inside.op == cot_ref)
        return true;
    return inside.op == cot_num || inside.op == cot_fnum || inside.op == cot_str ||
           inside.op == cot_sizeof || inside.op == cot_helper ||
           (inside.op == cot_obj && (inside.type.is_func() || inside.type.is_array()));
}

class FunctionReader : private ctree_visitor_t
{
  public:
    explicit FunctionReader(cfunc_t &function)
        : ctree_visitor_t(CV_PARENTS | CV_POST), function_(function), ranges_(function),
          conditions_(function, ranges_), variables_(*function.get_lvars())
    {
        text_.address = uint64_t(function.entry_ea);
    }

    FunctionText read()
    {
        read_lines();
        add_variables();
        apply_to(&function_.body, nullptr);
        drop_ambiguous();
        for (size_t number = 0; number < variables_.size(); ++number)
            if (is_seen_[number])
                text_.variables.push_back(std::move(found_[number]));
        return std::move(text_);
    }

  private:
    void read_lines()
    {
        line_of_item_.assign(function_.treeitems.size(), no_line);
        for (uint32_t number = 0; number < function_.sv.size(); ++number)
        {
            const PseudocodeLine line = read_line(function_, function_.sv[number].line);
            FunctionText::Line entry;
            entry.number = number;
            for (const std::vector<const cinsn_t *> *list : {&line.statements, &line.blocks})
                for (const cinsn_t *statement : *list)
                    set_line(*statement, number);
            for (const cexpr_t *expression : line.expressions)
                set_line(*expression, number);
            for (const cinsn_t *statement : line.statements)
                if (const std::vector<AddressRange> *code = ranges_.find(statement))
                    if (!ranges_.is_copy(statement))
                        entry.code.insert(entry.code.end(), code->begin(), code->end());
            if (!entry.code.empty())
                text_.lines.push_back(std::move(entry));
            // The name is in front of the variables, at the end of the
            // declaration.
            if (!text_.header && remove_tags(function_.sv[number].line) == "{")
                text_.header = number ? number - 1 : 0;
        }
    }

    void set_line(const citem_t &item, uint32_t number)
    {
        uint32_t &line = line_of_item_[size_t(item.index)];
        line = std::min(line, number);
    }

    uint32_t find_line(const citem_t &item) const
    {
        return item.index >= 0 && size_t(item.index) < line_of_item_.size()
                   ? line_of_item_[size_t(item.index)]
                   : no_line;
    }

    // Of an item, or else of what is around it.
    uint32_t line_of(const citem_t &item)
    {
        uint32_t line = find_line(item);
        for (size_t at = parents.size(); at-- > 0 && line == no_line;)
            if (parents[at] != nullptr)
                line = find_line(*parents[at]);
        return line;
    }

    // Conditions at the end of a loop are not in its first line.
    uint32_t line_of_condition(const cinsn_t &statement, const cexpr_t &condition)
    {
        const cexpr_t *part = &condition;
        for (; find_line(*part) == no_line && op_uses_x(part->op); part = part->x)
        {
        }
        const uint32_t line = find_line(*part);
        return line != no_line ? line : line_of(statement);
    }

    void add_variables()
    {
        found_.resize(variables_.size());
        is_seen_.resize(variables_.size());
        for (size_t number = 0; number < variables_.size(); ++number)
        {
            const lvar_t &variable = variables_[number];
            Variable &entry = found_[number];
            entry.name = variable.name.c_str();
            qstring text;
            if (variable.tif.print(&text))
                entry.type = text.c_str();
            text.clear();
            print_vdloc(&text, variable.location, variable.width);
            entry.location = text.c_str();
            entry.is_argument = variable.is_arg_var();
            entry.is_address_taken = variable.is_used_byref();
            entry.look = look_of(variable.tif);
            if (!entry.is_argument || variable.is_fake_var())
                continue;
            is_seen_[number] = true;
            Variable::Definition start;
            start.address = text_.address;
            start.line = text_.header;
            if (variable.is_reg1())
                start.place = name_decompiler_register(variable.get_reg1(), size_t(variable.width));
            if (start.place.empty())
                start.problem = variable.is_stk_var()
                                    ? "it is on the stack when the function starts"
                                    : "it is not in one register when the function starts";
            define(number, std::move(start), "");
        }
    }

    // `suffix` completes the place.
    void define(size_t number, Variable::Definition definition, const std::string &suffix,
                const cexpr_t *assignment = nullptr)
    {
        const lvar_t &variable = variables_[number];
        if (!definition.place.empty())
        {
            definition.place += suffix;
            if (can_be_number(variable.tif))
            {
                Site &site = add_site(Site::Kind::value, definition.line, definition.address);
                site.label = found_[number].name;
                site.place = definition.place;
                site.look = found_[number].look;
                if (assignment != nullptr)
                    describe(site, *assignment);
            }
        }
        found_[number].definitions.push_back(std::move(definition));
    }

    Site &add_site(Site::Kind kind, uint32_t line, uint64_t address)
    {
        Site &site = text_.sites.emplace_back();
        site.kind = kind;
        site.line = line;
        site.address = address;
        return site;
    }

    int idaapi visit_insn(cinsn_t *statement) override
    {
        const std::vector<Site::Way> ways = conditions_.read(*statement);
        if (ways.empty())
            return 0;
        const cexpr_t &condition = statement->op == cit_if      ? statement->cif->expr
                                   : statement->op == cit_while ? statement->cwhile->expr
                                   : statement->op == cit_do    ? statement->cdo->expr
                                                                : statement->cfor->expr;
        const uint32_t line = line_of_condition(*statement, condition);
        if (line != no_line)
            add_site(Site::Kind::branch, line, ways.front().jump).ways = ways;
        return 0;
    }

    // In the order in which the program computes them.
    int idaapi leave_expr(cexpr_t *expression) override
    {
        if (expression->op == cot_var)
            is_seen_[size_t(expression->v.idx)] = true;
        else if (is_assignment(expression->op) || is_step(expression->op))
            read_assignment(*expression);
        else if (expression->op == cot_call)
            read_call(*expression);
        if (is_memory(expression->op))
            read_memory(*expression);
        return 0;
    }

    // Tells what the value of an assignment is about.
    void describe(Site &site, const cexpr_t &assignment)
    {
        const citem_t *parent = parent_item();
        // Calls have notes with other values.
        site.is_obvious =
            parent != nullptr && parent->op == cit_expr && !assignment.contains_operator(cot_call);
        site.is_detail = assignment.op == cot_asg && is_constant(*assignment.y);
    }

    void read_assignment(const cexpr_t &expression)
    {
        const cexpr_t &target = *expression.x;
        const uint32_t line = line_of(expression);
        if (line == no_line)
            return;
        if (target.op == cot_var)
        {
            Variable::Definition definition;
            definition.address = uint64_t(expression.ea);
            definition.line = line;
            std::string suffix = ":after";
            find_definition(expression, variables_[size_t(target.v.idx)], definition, suffix);
            define(size_t(target.v.idx), std::move(definition), suffix, &expression);
            return;
        }
        if (const cexpr_t *variable = find_changed_part(target))
        {
            Variable::Definition definition;
            definition.address = uint64_t(expression.ea);
            definition.line = line;
            definition.problem = "only a part of the variable gets a value";
            define(size_t(variable->v.idx), std::move(definition), "");
            return;
        }
        if (!is_memory(target.op) || !can_be_number(target.type))
            return;
        const std::optional<insn_t> instruction = decode(expression.ea);
        if (!instruction || is_conditional_move(*instruction) || is_ambiguous(expression) ||
            !find_written_memory(*instruction, target.type.get_size()))
            return;
        Site &site = add_site(Site::Kind::value, line, uint64_t(expression.ea));
        site.label = print(target);
        site.place = "write";
        site.look = look_of(target.type);
        describe(site, expression);
    }

    // The variable of something like LOWORD(v) or v.field, or null.
    static const cexpr_t *find_changed_part(const cexpr_t &target)
    {
        const cexpr_t *part = &target;
        while (part->op == cot_memref || part->op == cot_cast ||
               (part->op == cot_idx && part->x->type.is_array()))
            part = part->x;
        if (part->op == cot_call && part->x->op == cot_helper && !part->a->empty())
            part = &part->a->front();
        return part->op == cot_var ? part : nullptr;
    }

    // Whether several instructions can give the value.
    static bool is_ambiguous(const cexpr_t &assignment)
    {
        if (is_step(assignment.op))
            return false;
        const ctype_t type = without_casts(*assignment.y).op;
        return type == cot_tern || type == cot_land || type == cot_lor;
    }

    // Finds the place that has the value of a variable, or the reason why there
    // is none.
    void find_definition(const cexpr_t &expression, const lvar_t &variable,
                         Variable::Definition &definition, std::string &suffix)
    {
        const size_t size = size_t(variable.width);
        const std::optional<insn_t> instruction = decode(expression.ea);
        if (!instruction)
            definition.problem = "no instruction belongs to the assignment";
        else if (is_ambiguous(expression))
            definition.problem = "several instructions can give the value";
        else if (is_conditional_move(*instruction))
            definition.problem = "the instruction only sometimes gives the value";
        else if (is_call_insn(*instruction))
        {
            const cexpr_t *call =
                expression.op == cot_asg ? &without_casts(*expression.y) : nullptr;
            const bool is_call = call != nullptr && call->op == cot_call &&
                                 call->ea == expression.ea && size <= call->type.get_size();
            const std::optional<ea_t> next = find_successor(*instruction);
            if (is_call && next)
                definition.place = find_result(*call, size);
            if (definition.place.empty())
                definition.problem = "the result of the call is not in one register";
            else
                definition.address = uint64_t(*next);
            suffix = ":returned";
        }
        else if (variable.is_reg1())
        {
            if (sets_register(*instruction, variable.get_reg1(), size))
                definition.place = name_decompiler_register(variable.get_reg1(), size);
            if (definition.place.empty())
                definition.problem = "the instruction does not set the register of the variable";
        }
        else if (variable.is_stk_var())
        {
            const std::optional<int> operand = find_written_memory(*instruction, size);
            const bool is_variable =
                operand && is_stkvar(get_flags(expression.ea), *operand) &&
                calc_stkvar_struc_offset_ea(expression.ea, *instruction, *operand) ==
                    ea_t(variable.location.stkoff() - function_.get_stkoff_delta());
            if (is_variable)
                definition.place = "write";
            else
                definition.problem = "the instruction does not write the variable";
            suffix.clear();
        }
        else
            definition.problem = "the variable is not in one place";
    }

    // The register that has the first bytes of the result of a call, or empty.
    static std::string find_result(const cexpr_t &call, size_t size)
    {
        func_type_data_t type;
        if (!call.a->functype.get_func_details(&type) || !type.retloc.is_reg1() ||
            type.retloc.regoff())
            return "";
        return name_register(type.retloc.reg1(), size);
    }

    void read_call(const cexpr_t &call)
    {
        if (call.x->op == cot_helper)
            return;
        const std::optional<insn_t> instruction = decode(call.ea);
        const uint32_t line = line_of(call);
        if (!instruction || line == no_line)
            return;
        // At the end of a function, a call can be a jump.
        const bool is_call = is_call_insn(*instruction);
        if (!is_call && (read_conditional_jump(*instruction) || find_successor(*instruction)))
            return;
        const cexpr_t &target = without_casts(*call.x);
        const std::string name = print(target);
        Site &site = add_site(Site::Kind::call, line, uint64_t(call.ea));
        site.label = name;
        // The text has the name of a function from another module.
        site.is_indirect = target.op != cot_obj || (!is_code(get_flags(target.obj_ea)) &&
                                                    segtype(target.obj_ea) != SEG_XTRN);
        add_arguments(call, line);
        if (is_call)
            add_result(call, line, name);
    }

    void add_arguments(const cexpr_t &call, uint32_t line)
    {
        func_type_data_t type;
        if (!call.a->functype.get_func_details(&type))
            return;
        const size_t count = std::min(type.size(), call.a->size());
        for (size_t number = 0; number < count; ++number)
        {
            const funcarg_t &wanted = type[number];
            const carg_t &argument = (*call.a)[number];
            if (argument.is_vararg || is_constant(argument) || !wanted.argloc.is_reg1() ||
                wanted.argloc.regoff() || !can_be_number(wanted.type))
                continue;
            const std::string place = name_register(wanted.argloc.reg1(), wanted.type.get_size());
            if (place.empty())
                continue;
            Site &site = add_site(Site::Kind::value, line, uint64_t(call.ea));
            const cexpr_t &value = without_casts(argument);
            site.label = value.op == cot_var    ? found_[size_t(value.v.idx)].name
                         : !wanted.name.empty() ? wanted.name.c_str()
                                                : "argument " + std::to_string(number + 1);
            site.place = place;
            site.look = look_of(wanted.type);
        }
    }

    // When no variable gets it.
    void add_result(const cexpr_t &call, uint32_t line, const std::string &name)
    {
        const citem_t *user = nullptr;
        for (size_t at = parents.size(); at-- > 0;)
        {
            user = parents[at];
            if (user == nullptr || user->op != cot_cast)
                break;
        }
        const std::optional<insn_t> instruction = decode(call.ea);
        const std::optional<ea_t> next =
            instruction ? find_successor(*instruction) : std::optional<ea_t>();
        if (user == nullptr || user->op == cit_expr || user->op == cot_asg || !next ||
            !can_be_number(call.type))
            return;
        const std::string place = find_result(call, call.type.get_size());
        if (place.empty())
            return;
        Site &site = add_site(Site::Kind::value, line, uint64_t(*next));
        site.label = name + "()";
        site.place = place + ":returned";
        site.look = look_of(call.type);
    }

    // Memory that an expression reads.
    void read_memory(const cexpr_t &expression)
    {
        const citem_t *user = parent_item();
        if (user != nullptr && user->is_expr())
        {
            const cexpr_t &parent = *static_cast<const cexpr_t *>(user);
            const bool is_target = is_assignment(parent.op) && parent.x == &expression;
            if (is_target || is_step(parent.op) || parent.op == cot_ref ||
                parent.op == cot_memref || parent.op == cot_sizeof)
                return;
        }
        const std::optional<insn_t> instruction = decode(expression.ea);
        const uint32_t line = line_of(expression);
        if (!instruction || line == no_line || !can_be_number(expression.type) ||
            !find_read_memory(*instruction, expression.type.get_size()))
            return;
        Site &site = add_site(Site::Kind::value, line, uint64_t(expression.ea));
        site.label = print(expression);
        site.place = "read";
        site.look = look_of(expression.type);
        site.is_detail = true;
    }

    std::string print(const cexpr_t &expression) const
    {
        qstring text;
        expression.print1(&text, &function_);
        std::string label = remove_tags(text);
        if (label.size() > longest_label)
        {
            size_t end = longest_label - 1;
            // Not inside of a character.
            while (end && (uint8_t(label[end]) & 0xc0) == 0x80)
                --end;
            label = label.substr(0, end) + u8"\u2026";
        }
        return label;
    }

    // When statements share an instruction, nobody knows which of them ran.
    void drop_ambiguous()
    {
        using Key = std::tuple<Site::Kind, uint64_t, std::string>;
        const auto key_of = [](const Site &site)
        { return Key(site.kind, site.address, site.place); };
        std::map<Key, std::set<uint32_t>> lines;
        for (const Site &site : text_.sites)
            lines[key_of(site)].insert(site.line);
        std::set<Key> seen;
        std::vector<Site> sites;
        for (Site &site : text_.sites)
        {
            const Key key = key_of(site);
            if (lines.at(key).size() == 1 && seen.insert(key).second)
                sites.push_back(std::move(site));
        }
        text_.sites = std::move(sites);

        std::map<std::pair<uint64_t, std::string>, std::set<uint32_t>> definitions;
        for (const Variable &variable : found_)
            for (const Variable::Definition &definition : variable.definitions)
                definitions[{definition.address, definition.place}].insert(definition.line);
        for (Variable &variable : found_)
            for (Variable::Definition &definition : variable.definitions)
                if (!definition.place.empty() &&
                    definitions.at({definition.address, definition.place}).size() > 1)
                {
                    definition.place.clear();
                    definition.problem = "several statements have the same instruction";
                }
    }

    cfunc_t &function_;
    const StatementRanges ranges_;
    const ConditionReader conditions_;
    const lvars_t &variables_;
    FunctionText text_;
    // By the numbers of the items.
    std::vector<uint32_t> line_of_item_;
    // By the numbers of the variables. Only those that the text has are shown.
    std::vector<Variable> found_;
    std::vector<bool> is_seen_;
};
} // namespace

FunctionText read_function(cfunc_t &function) { return FunctionReader(function).read(); }
} // namespace chernobog::trace::ida
