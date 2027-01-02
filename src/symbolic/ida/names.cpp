#include "names.hpp"
#include "common/warn_off.h"
#include <frame.hpp>
#include <nalt.hpp>
#include <name.hpp>
#include "common/warn_on.h"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// A pointer can lead to very many structures. The ones that come first are the closest.
constexpr size_t most_types = 2000;
} // namespace

NameReader::NameReader(ea_t function, const Code &code)
    : function_(function), code_(code), registers_(RegisterMap::ask())
{
}

// Types.

uint32_t NameReader::find_type(tinfo_t type)
{
    if (type.empty())
        return Type::none;
    if (const auto found = types_.find(type); found != types_.end())
        return found->second;
    Type result;
    const size_t size = type.get_size();
    result.size = size == BADSIZE ? 0 : size;
    tinfo_t of;
    if (type.is_ptr())
    {
        of = type.get_pointed_object();
        while (of.is_array())
            of = of.get_array_element();
        if (!of.empty() && !of.is_void() && !of.is_func() && of.get_size() != BADSIZE &&
            of.get_size() != 0)
            result.kind = Type::Kind::pointer;
    }
    else if (type.is_array())
    {
        of = type.get_array_element();
        result.kind = Type::Kind::array;
    }
    else if (type.is_func())
    {
        of = type.get_rettype();
        result.kind = Type::Kind::function;
        result.size = 0;
    }
    else if (type.is_udt())
    {
        result.kind = Type::Kind::structure;
        qstring name;
        if (type.get_type_name(&name))
            result.name = name.c_str();
        else
            result.name = "structure_" + std::to_string(names.types.size());
    }
    if (result.size == 0 && result.kind != Type::Kind::function && result.kind != Type::Kind::array)
        return types_[type] = Type::none;
    const auto number = uint32_t(names.types.size());
    types_[type] = number;
    const bool has_part = result.kind != Type::Kind::value && result.kind != Type::Kind::structure;
    if (result.kind == Type::Kind::structure)
        open_.emplace_back(number, type);
    names.types.push_back(std::move(result));
    if (has_part)
    {
        const uint32_t part = find_type(of);
        names.types[number].of = part;
    }
    return number;
}

void NameReader::fill_structures()
{
    for (size_t next = 0; next < open_.size() && names.types.size() < most_types; ++next)
    {
        const auto [number, type] = open_[next];
        udt_type_data_t members;
        if (!type.get_udt_details(&members))
            continue;
        std::vector<Type::Field> fields;
        for (const udm_t &member : members)
            if (!member.is_bitfield() && member.offset % 8 == 0)
                if (const uint32_t of = find_type(member.type); of != Type::none)
                    fields.push_back({member.name.c_str(), member.offset / 8, of});
        names.types[number].fields = std::move(fields);
    }
    open_.clear();
}

// The function.

std::optional<Place> NameReader::find_place(int number, uint64_t bytes) const
{
    const mreg_t micro = reg2mreg(number);
    if (micro == mr_none || bytes == 0 || bytes > Number::most_bits / 8)
        return std::nullopt;
    const std::vector<Place> places = registers_.find(micro, uint32_t(bytes));
    return places.size() == 1 ? std::optional<Place>(places[0]) : std::nullopt;
}

Signature NameReader::read_signature()
{
    Signature signature;
    const auto add = [&](std::string name, std::optional<Place> place, uint64_t distance,
                         uint64_t bytes, uint32_t type, bool is_guess)
    {
        Signature::Parameter &parameter = signature.parameters.emplace_back();
        parameter.name = std::move(name);
        parameter.place = place;
        parameter.distance = distance;
        parameter.bits = uint32_t(bytes * 8);
        parameter.type = type;
        parameter.is_guess = is_guess;
    };
    const uint64_t word = code_.address_bits / 8;
    tinfo_t type;
    func_type_data_t function;
    const bool is_known = get_tinfo(&type, function_) && type.get_func_details(&function);
    if (is_known)
    {
        // The address to which an x86 function returns is in front of them.
        const uint64_t first =
            code_.architecture == "x86-64" || code_.architecture == "i386" ? word : 0;
        for (size_t at = 0; at < function.size(); ++at)
        {
            const funcarg_t &each = function[at];
            const std::string name =
                each.name.empty() ? "a" + std::to_string(at + 1) : std::string(each.name.c_str());
            const size_t bytes = each.type.get_size();
            if (bytes == BADSIZE || bytes == 0 || bytes > Number::most_bits / 8)
                continue;
            const argloc_t &location = each.argloc;
            if (location.is_stkoff())
                add(name, std::nullopt, first + uint64_t(location.stkoff()), bytes,
                    find_type(each.type), false);
            else if (location.is_reg2() && bytes > word)
            {
                add(name, find_place(location.reg1(), word), 0, word, Type::none, false);
                add(name + "_high", find_place(location.reg2(), bytes - word), 0, bytes - word,
                    Type::none, false);
            }
            else if (location.is_reg1())
                add(name, find_place(location.reg1(), bytes), 0, bytes, find_type(each.type),
                    false);
        }
        signature.parameters.erase(std::remove_if(signature.parameters.begin(),
                                                  signature.parameters.end(),
                                                  [](const Signature::Parameter &each)
                                                  { return !each.place && each.distance == 0; }),
                                   signature.parameters.end());
    }
    else
        for (const Place &place : registers_.list_arguments())
            add("a" + std::to_string(signature.parameters.size() + 1), place, 0, place.size,
                Type::none, true);

    signature.passed = registers_.list_arguments();

    const auto add_result = [&](int number, size_t bytes)
    {
        if (const std::optional<Place> place = find_place(number, bytes))
            signature.results.push_back(*place);
    };
    const size_t bytes =
        !is_known || function.rettype.is_void() ? 0 : size_t(function.rettype.get_size());
    if (!is_known)
        signature.results.push_back(registers_.result());
    else if (bytes != 0 && function.retloc.is_reg2() && bytes > word && bytes <= 2 * word)
    {
        add_result(function.retloc.reg1(), word);
        add_result(function.retloc.reg2(), bytes - word);
    }
    else if (bytes != 0 && bytes != BADSIZE && function.retloc.is_reg1())
    {
        add_result(function.retloc.reg1(), bytes);
        signature.result_type = find_type(function.rettype);
    }
    // A large result is in memory, and its address is in the register.
    else if (bytes != 0)
        signature.results.push_back(registers_.result());

    // Everything else belongs to the caller.
    std::vector<bool> is_free(code_.register_bytes, false);
    const auto mark = [&](const Place &place)
    {
        for (uint64_t at = place.offset; at < place.offset + place.size && at < is_free.size();
             ++at)
            is_free[size_t(at)] = true;
    };
    for (const Place &place : registers_.list_free())
        mark(place);
    if (const auto &unit = registers_.floating_unit())
        for (const Place &place : registers_.list_floating_unit(
                 {{unit->x87, 8 * 16}, {unit->mmx, 8 * 8}, {unit->status, 2}}))
            mark(place);
    for (const Place &place : signature.results)
        mark(place);
    mark(registers_.stack_pointer());
    for (const Register &each : code_.registers)
    {
        if (each.is_temporary)
            continue;
        for (uint32_t start = 0; start < each.place.size;)
        {
            const auto is_taken = [&](uint32_t at) { return is_free[each.place.offset + at]; };
            if (is_taken(start))
            {
                ++start;
                continue;
            }
            uint32_t end = start;
            while (end < each.place.size && !is_taken(end))
                ++end;
            const Place part{each.place.offset + start, end - start};
            signature.saved.push_back(part);
            mark(part);
            start = end;
        }
    }
    fill_structures();
    return signature;
}

// Names.

void NameReader::read_frame(std::optional<int64_t> frame_start)
{
    range_t back;
    tinfo_t frame;
    const bool has_frame =
        get_frame_part_ea(&back, function_, FPC_RETADDR) && get_func_frame_ea(&frame, function_);
    udt_type_data_t members;
    if (has_frame && frame.get_udt_details(&members))
        for (const udm_t &member : members)
            if (!member.is_special_member() && !member.is_bitfield() && member.size >= 8)
                names.slots.try_emplace(
                    int64_t(member.offset / 8) - int64_t(back.start_ea),
                    Names::Item{member.name.c_str(), member.size / 8, find_type(member.type)});
    lvar_uservec_t given;
    if (restore_user_lvar_settings(&given, function_))
        for (const lvar_saved_info_t &each : given.lvvec)
        {
            if (each.name.empty())
                continue;
            const vdloc_t &location = each.ll.location;
            // There is no size when only the name is another one.
            const uint64_t size = each.size > 0 ? uint64_t(each.size) : 0;
            if (location.is_stkoff() && has_frame && frame_start)
            {
                Names::Item &item =
                    names.slots[int64_t(location.stkoff()) + *frame_start - int64_t(back.start_ea)];
                item.name = each.name.c_str();
                if (size != 0)
                    item = {item.name, size, find_type(each.type)};
            }
            else if (location.is_reg1())
            {
                const std::vector<Place> places =
                    registers_.find(mreg_t(location.reg1()), size != 0 ? uint32_t(size) : 1);
                // The address can be inside of the instruction.
                if (places.size() == 1)
                    names.variables.push_back(
                        {each.name.c_str(), get_item_head(each.ll.defea), places[0]});
            }
        }
    fill_structures();
}

void NameReader::read_items(const std::vector<uint64_t> &addresses)
{
    for (const uint64_t address : addresses)
    {
        const ea_t start = get_item_head(ea_t(address));
        if (!is_mapped(start) || names.items.count(start) != 0)
            continue;
        const qstring name = get_name(start);
        if (name.empty())
            continue;
        const flags64_t flags = get_flags(start);
        Names::Item item{name.c_str(), 0, Type::none};
        tinfo_t type;
        const bool is_function = is_func(flags) || is_code(flags);
        if (!is_function)
            item.size = get_item_size(start);
        if (get_tinfo(&type, start) && type.is_func() == is_function)
            item.type = find_type(type);
        else if (!is_function && !is_unknown(flags) && !is_strlit(flags) && !is_struct(flags))
        {
            // An array of numbers has no type.
            const asize_t size = get_data_elsize(start, flags);
            tinfo_t number;
            number.create_simple_type(size == 1   ? BTF_UINT8
                                      : size == 2 ? BTF_UINT16
                                      : size == 4 ? BTF_UINT32
                                      : size == 8 ? BTF_UINT64
                                                  : BT_UNK);
            if (size != 0 && size < item.size)
                number.create_array(number, uint32_t(item.size / size));
            if (size == 1 || size == 2 || size == 4 || size == 8)
                item.type = find_type(number);
        }
        // Something from another file has no bytes here.
        if (getseg(start) && getseg(start)->type == SEG_XTRN)
            item = {name.c_str(), 0, item.type};
        names.items.emplace(start, std::move(item));
    }
    fill_structures();
}
} // namespace chernobog::symbolic
