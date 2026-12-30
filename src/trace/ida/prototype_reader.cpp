#include "prototype_reader.hpp"
#include "instructions.hpp"
#include "../../common/warn_off.h"
#include <nalt.hpp>
#include <typeinf.hpp>
#include "../../common/warn_on.h"

namespace chernobog::trace::ida
{
namespace
{
// More bytes are no single value that people could read.
constexpr size_t widest_value = 16;

Parameter read_parameter(const tinfo_t &type, const argloc_t &location)
{
    Parameter parameter;
    qstring text;
    if (type.print(&text))
        parameter.type = text.c_str();
    parameter.look = look_of(type);
    const size_t size = type.get_size();
    if (size == BADSIZE || size == 0 || size > widest_value)
        return parameter;
    parameter.size = uint32_t(size);
    if (location.is_reg1() && !location.regoff())
        parameter.place = name_register(location.reg1(), size);
    else if (location.is_stkoff() && location.stkoff() >= 0)
        parameter.stack = uint64_t(location.stkoff());
    return parameter;
}
} // namespace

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

std::optional<Prototype> read_prototype(ea_t function)
{
    if (!init_hexrays_plugin())
        return std::nullopt;
    tinfo_t type;
    func_type_data_t details;
    if (!get_tinfo(&type, function) || !type.is_func() || !type.get_func_details(&details))
        return std::nullopt;
    Prototype prototype;
    prototype.is_variadic = details.is_vararg_cc();
    for (const funcarg_t &argument : details)
    {
        Parameter parameter = read_parameter(argument.type, argument.argloc);
        parameter.name = argument.name.c_str();
        prototype.arguments.push_back(std::move(parameter));
    }
    if (!details.rettype.is_void())
        prototype.result = read_parameter(details.rettype, details.retloc);
    return prototype;
}
} // namespace chernobog::trace::ida
