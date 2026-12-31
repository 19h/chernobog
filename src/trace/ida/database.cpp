#include "database.hpp"
#include "conclusions.hpp"
#include "decompiler.hpp"
#include "function_reader.hpp"
#include "prototype_reader.hpp"
#include "scheduler.hpp"
#include "../identity.hpp"
#include "../value_text.hpp"
#include "../../common/warn_off.h"
#include <pro.h>
#include <bytes.hpp>
#include <fixup.hpp>
#include <funcs.hpp>
#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <nalt.hpp>
#include <name.hpp>
#include <segment.hpp>
#include "../../common/warn_on.h"
#include <algorithm>
#include <set>

namespace chernobog::trace::ida
{
namespace
{
// Sets the flags of bytes that have a value.
void read_bytes(uint64_t address, uint8_t *bytes, size_t size, std::vector<uint8_t> &mask)
{
    mask.assign((size + 7) / 8, 0);
    get_bytes(bytes, ssize_t(size), ea_t(address), GMB_READALL, mask.data());
}

bool has(const std::vector<uint8_t> &mask, size_t at) { return mask[at / 8] >> (at % 8) & 1; }

rxt::ImageFormat find_format()
{
    switch (inf_get_filetype())
    {
    case f_ELF:
        return rxt::ImageFormat::elf;
    case f_PE:
        return rxt::ImageFormat::pe;
    case f_MACHO:
        return rxt::ImageFormat::mach_o;
    default:
        return rxt::ImageFormat::unknown;
    }
}

// The address after the program. Segments for names from elsewhere follow it,
// but they were never in memory.
uint64_t find_end()
{
    uint64_t end = 0;
    for (int number = 0; number < get_segm_qty(); ++number)
    {
        const segment_t *segment = getnseg(number);
        if (segment != nullptr && segment->type != SEG_XTRN && segment->type != SEG_ABSSYM &&
            segment->type != SEG_COMM && segment->type != SEG_NULL && segment->type != SEG_UNDF)
            end = std::max(end, uint64_t(segment->end_ea));
    }
    return end;
}
} // namespace

const DatabaseImage &CurrentDatabase::describe()
{
    image_.base = uint64_t(get_imagebase());
    const uint64_t end = find_end();
    image_.size = end > image_.base ? end - image_.base : 0;
    if (is_known_)
        return image_;
    is_known_ = true;
    char name[QMAXPATH] = "";
    if (get_root_filename(name, sizeof name) > 0)
        image_.name = name;
    image_.format = find_format();
    image_.isas = instruction_sets();
    uchar digest[sizeof(Digest)];
    if (retrieve_input_file_sha256(digest))
        std::copy_n(digest, sizeof digest, image_.digest.emplace().begin());
    std::vector<uint8_t> mask;
    const std::optional<FileIdentity> identity = read_identity(
        [&](uint64_t offset, uint8_t *bytes, size_t size)
        {
            if (offset > image_.size || size > image_.size - offset)
                return false;
            read_bytes(image_.base + offset, bytes, size, mask);
            for (size_t at = 0; at < size; ++at)
                if (!has(mask, at))
                    return false;
            return true;
        });
    // A header of another format is only data.
    if (identity &&
        (image_.format == rxt::ImageFormat::unknown || image_.format == identity->format))
    {
        image_.format = identity->format;
        image_.identity = identity->identity;
    }
    return image_;
}

DatabaseCode CurrentDatabase::read(uint64_t address, size_t size)
{
    DatabaseCode code;
    code.bytes.resize(size);
    code.is_known.resize(size);
    code.is_fixed.resize(size);
    std::vector<uint8_t> mask;
    read_bytes(address, code.bytes.data(), size, mask);
    for (size_t at = 0; at < size; ++at)
        code.is_known[at] = has(mask, at);

    // One that begins before the first byte can reach it.
    constexpr uint64_t widest = 16;
    ea_t source =
        address > widest ? get_next_fixup_ea(ea_t(address - widest - 1)) : get_first_fixup_ea();
    for (; source != BADADDR && uint64_t(source) < address + size;
         source = get_next_fixup_ea(source))
    {
        fixup_data_t fixup;
        if (!get_fixup(&fixup, source))
            continue;
        const int width = calc_fixup_size(fixup.get_type());
        const uint64_t end = uint64_t(source) + uint64_t(width > 0 ? width : 0);
        for (uint64_t at = std::max(uint64_t(source), address); at < end && at < address + size;
             ++at)
            code.is_fixed[size_t(at - address)] = true;
    }
    return code;
}

DatabaseFunction describe_function(func_t *function)
{
    DatabaseFunction result;
    result.address = uint64_t(function->start_ea);
    func_tail_iterator_t areas(function);
    for (bool has_area = areas.main(); has_area; has_area = areas.next())
    {
        const range_t &area = areas.chunk();
        if (!area.empty())
            result.areas.push_back({uint64_t(area.start_ea), uint64_t(area.end_ea) - 1});
    }
    return result;
}

std::vector<DatabaseFunction> CurrentDatabase::functions()
{
    std::vector<DatabaseFunction> functions;
    const size_t count = get_func_qty();
    functions.reserve(count);
    for (size_t number = 0; number < count; ++number)
        if (func_t *function = getn_func(number))
            functions.push_back(describe_function(function));
    return functions;
}

std::string CurrentDatabase::name(uint64_t address)
{
    qstring name;
    if (get_ea_name(&name, ea_t(address), GN_VISIBLE | GN_SHORT | GN_DEMANGLED) <= 0)
        return "";
    return name.c_str();
}

std::optional<uint64_t> CurrentDatabase::find(const std::string &name)
{
    const ea_t address = get_name_ea(BADADDR, name.c_str());
    return address == BADADDR ? std::nullopt : std::optional<uint64_t>(address);
}

std::optional<Prototype> CurrentDatabase::prototype(uint64_t address)
{
    return read_prototype(ea_t(address));
}

FunctionText CurrentDatabase::read_text(uint64_t address)
{
    if (!init_hexrays_plugin())
        throw UnavailableError("there is no decompiler for this program");
    func_t *function = get_func(ea_t(address));
    if (function == nullptr)
        throw UnavailableError("there is no function at this address");
    hexrays_failure_t failure;
    const cfuncptr_t text = decompile(function, &failure);
    if (text == nullptr)
    {
        // A window can ask while the decompiler works. It would remember this answer.
        if (failure.code == MERR_BUSY)
            mark_cfunc_dirty(function->start_ea);
        throw UnavailableError(std::string("the decompiler failed: ") + failure.desc().c_str());
    }
    text->get_pseudocode();
    return read_function(*text);
}

ClaimCollection CurrentDatabase::claims(const std::vector<uint64_t> &functions, bool decompiles)
{
    // Any address of a function stands for it.
    std::set<uint64_t> starts;
    for (const uint64_t address : functions)
    {
        func_t *function = get_func(ea_t(address));
        if (function == nullptr)
            throw UnavailableError("there is no function at " + hexadecimal(address));
        if (!starts.insert(uint64_t(function->start_ea)).second || !decompiles ||
            conclusions::has(function->start_ea))
            continue;
        if (!init_hexrays_plugin())
            throw UnavailableError("there is no decompiler for this program");
        // A text that the decompiler still has would not tell anything.
        hexrays_failure_t failure;
        if (::decompile(function, &failure, DECOMP_NO_WAIT | DECOMP_NO_CACHE) == nullptr)
            throw UnavailableError(std::string("the decompiler failed: ") + failure.desc().c_str());
    }
    return conclusions::find({starts.begin(), starts.end()});
}

Priorities *CurrentDatabase::priorities() { return &scheduler::current(); }

std::string CurrentDatabase::path()
{
    const char *path = get_path(PATH_TYPE_IDB);
    return path != nullptr ? path : "";
}

std::vector<rxt::Isa> CurrentDatabase::instruction_sets()
{
    using rxt::Isa;
    switch (PH.id)
    {
    case PLFM_386:
        return {Isa::x86_64};
    case PLFM_ARM:
        if (inf_is_64bit())
            return {Isa::aarch64};
        return {Isa::aarch32, Isa::cortex_m, Isa::aarch64};
    case PLFM_RISCV:
        if (inf_is_64bit())
            return {Isa::riscv64};
        return {};
    default:
        break;
    }
    // Modules from others have no constants in the SDK.
    qstring name = inf_get_procname();
    qstrlwr(name.begin());
    if (name.find("hexagon") != qstring::npos || name.find("qdsp6") != qstring::npos)
        return {Isa::hexagon};
    if (name.find("bpf") != qstring::npos)
        return {Isa::ebpf};
    return {};
}
} // namespace chernobog::trace::ida
