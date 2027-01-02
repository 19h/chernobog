#include "registers.hpp"
#include "common/warn_off.h"
#include <ida.hpp>
#include <idp.hpp>
#include "common/warn_on.h"
#include <algorithm>
#include <array>
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
// Hex-Rays does not have these registers. Later micro registers are moved up to make room.
constexpr uint32_t first_extra = 1 << 12, extra_size = 16;

struct Request
{
    std::string name;
    uint32_t size;
    // The name of a part that Hex-Rays has a second time, and its size.
    std::string second;
    uint32_t second_size;
};

std::string numbered(const char *name, unsigned number) { return name + std::to_string(number); }

std::vector<Request> list_x86(bool is_64)
{
    std::vector<Request> list;
    const uint32_t size = is_64 ? 8 : 4;
    const char *const prefix = is_64 ? "r" : "e";
    for (const char *name : {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"})
        list.push_back({std::string(prefix) + name, size, "", 0});
    if (is_64)
        for (unsigned number = 8; number < 16; ++number)
            list.push_back({numbered("r", number), size, "", 0});
    for (unsigned number = 0; number < (is_64 ? 16u : 8u); ++number)
        list.push_back({numbered("ymm", number), 32, numbered("xmm", number), 16});
    return list;
}

std::vector<Request> list_arm(bool is_64)
{
    std::vector<Request> list;
    if (is_64)
    {
        for (unsigned number = 0; number < 31; ++number)
            list.push_back({numbered("x", number), 8, "", 0});
        list.push_back({"sp", 8, "", 0});
        for (unsigned number = 0; number < 32; ++number)
            list.push_back({numbered("v", number), 16, "", 0});
        return list;
    }
    for (unsigned number = 0; number < 13; ++number)
        list.push_back({numbered("r", number), 4, "", 0});
    list.push_back({"sp", 4, "", 0});
    list.push_back({"lr", 4, "", 0});
    for (unsigned number = 0; number < 32; ++number)
        list.push_back({numbered("d", number), 8, "", 0});
    return list;
}

std::vector<Request> list_riscv()
{
    std::vector<Request> list;
    for (const char *name : {"ra", "sp", "gp", "tp"})
        list.push_back({name, 8, "", 0});
    for (unsigned number = 0; number < 7; ++number)
        list.push_back({numbered("t", number), 8, "", 0});
    for (unsigned number = 0; number < 12; ++number)
        list.push_back({numbered("s", number), 8, "", 0});
    for (unsigned number = 0; number < 8; ++number)
        list.push_back({numbered("a", number), 8, "", 0});
    return list;
}

mreg_t find_micro_register(const std::string &name)
{
    reg_info_t found;
    return parse_reg_name(&found, name.c_str()) ? reg2mreg(found.reg) : mr_none;
}

// For registers that `reg2mreg` does not know. STD writes `df` in the microcode, for example.
mreg_t find_by_micro_name(const char *wanted)
{
    qstring name;
    for (mreg_t micro = mr_first; micro < mreg_t(first_extra); ++micro)
        if (get_mreg_name(&name, micro, 1) > 0 && name == wanted)
            return micro;
    return mr_none;
}

std::optional<RegisterMap::FloatingUnit> find_floating_unit()
{
    RegisterMap::FloatingUnit unit;
    // ST(0) is the last one.
    unit.x87 = find_micro_register("st7");
    unit.mmx = find_micro_register("mm0");
    unit.status = find_by_micro_name("fps");
    unit.conditions = {{8, find_by_micro_name("c0")},
                       {10, find_by_micro_name("c2")},
                       {14, find_by_micro_name("c3")}};
    const std::array<mreg_t, 6> all = {
        unit.x87,           unit.mmx, unit.status, unit.conditions[8], unit.conditions[10],
        unit.conditions[14]};
    if (std::find(all.begin(), all.end(), mr_none) != all.end() ||
        find_micro_register("st0") != unit.x87 + 7 * 16 ||
        find_micro_register("mm7") != unit.mmx + 7 * 8)
        throw std::runtime_error("the registers of x87 are not where they are expected");
    return unit;
}
} // namespace

RegisterMap::RegisterMap(std::string architecture, uint32_t address_bits, std::string stack_pointer,
                         const std::vector<Entry> &entries,
                         const std::map<mreg_t, Segment> &segments, mreg_t direction,
                         std::optional<FloatingUnit> floating_unit)
    : architecture_(std::move(architecture)), address_bits_(address_bits), direction_(direction),
      floating_unit_(std::move(floating_unit))
{
    for (const auto &[micro, segment] : segments)
        segments_[uint64_t(micro)] = segment;
    for (const Entry &entry : entries)
    {
        const Place place{uint32_t(entry.first), entry.size};
        registers_.push_back({place, entry.name, false});
        if (entry.second != mr_none && entry.second != entry.first)
            moved_[entry.second] = {place.offset, entry.second_size};
    }
    // The flags are the same for every processor.
    const char *const names[] = {"cf", "zf", "sf", "of", "pf"};
    for (uint32_t number = 0; number < 5; ++number)
        registers_.push_back({{uint32_t(mr_cf) + number, 1}, names[number], false});
    if (architecture_ == "x86-64" || architecture_ == "i386")
    {
        const uint32_t size = address_bits_ / 8;
        fs_base_ = Place{first_extra, size};
        gs_base_ = Place{first_extra + 8, size};
        registers_.push_back({*fs_base_, "fs_base", false});
        registers_.push_back({*gs_base_, "gs_base", false});
    }
    const std::optional<Place> pointer = find(stack_pointer);
    if (!pointer)
        throw std::runtime_error("the stack pointer is not in the list of registers");
    stack_pointer_ = *pointer;
}

RegisterMap RegisterMap::ask()
{
    const bool is_64 = inf_is_64bit();
    // The lowest byte of a number comes first in every load and store.
    if (inf_is_be())
        throw std::runtime_error("programs with the highest byte first are not supported");
    std::string architecture, stack_pointer = "sp";
    std::vector<Request> requests;
    if (PH.id == PLFM_386)
    {
        architecture = is_64 ? "x86-64" : "i386";
        stack_pointer = is_64 ? "rsp" : "esp";
        requests = list_x86(is_64);
    }
    else if (PH.id == PLFM_ARM)
    {
        architecture = is_64 ? "aarch64" : "aarch32";
        requests = list_arm(is_64);
    }
    else if (PH.id == PLFM_RISCV && is_64)
    {
        architecture = "riscv64";
        requests = list_riscv();
    }
    else
        throw std::runtime_error("this processor is not supported");
    std::vector<Entry> entries;
    for (const Request &request : requests)
    {
        Entry entry{request.name, find_micro_register(request.name), request.size, mr_none, 0};
        if (!request.second.empty())
        {
            entry.second = find_micro_register(request.second);
            entry.second_size = request.second_size;
        }
        if (entry.first != mr_none)
            entries.push_back(std::move(entry));
    }
    std::map<mreg_t, Segment> segments;
    if (PH.id == PLFM_386)
        for (const auto &[name, segment] :
             {std::pair("cs", Segment::flat), std::pair("ds", Segment::flat),
              std::pair("ss", Segment::flat), std::pair("es", Segment::flat),
              std::pair("fs", Segment::fs), std::pair("gs", Segment::gs)})
            if (const mreg_t micro = find_micro_register(name); micro != mr_none)
                segments[micro] = segment;
    const bool is_x86 = PH.id == PLFM_386;
    return RegisterMap(std::move(architecture), is_64 ? 64 : 32, std::move(stack_pointer), entries,
                       segments, is_x86 ? find_by_micro_name("df") : mr_none,
                       is_x86 ? find_floating_unit() : std::nullopt);
}

std::vector<Place> RegisterMap::list_floating_unit(const std::map<mreg_t, uint32_t> &used) const
{
    std::vector<Place> places;
    if (!floating_unit_)
        return places;
    const auto add = [&](mreg_t first, uint32_t size)
    {
        for (const Place &place : find(first, size))
            places.push_back(place);
    };
    const auto is_used = [&](mreg_t first, uint32_t size)
    {
        return std::any_of(used.begin(), used.end(),
                           [&](const auto &entry)
                           {
                               return uint32_t(entry.first) < uint32_t(first) + size &&
                                      uint32_t(first) < uint32_t(entry.first) + entry.second;
                           });
    };
    for (uint32_t number = 0; number < 8; ++number)
        for (const auto &[first, size] :
             {std::pair(floating_unit_->x87, 16u), std::pair(floating_unit_->mmx, 8u)})
            if (is_used(first + mreg_t(number * size), size))
                add(first + mreg_t(number * size), size);
    bool has_status = is_used(floating_unit_->status, 2);
    for (const auto &[bit, condition] : floating_unit_->conditions)
        has_status |= is_used(condition, 1);
    if (has_status)
    {
        add(floating_unit_->status, 2);
        for (const auto &[bit, condition] : floating_unit_->conditions)
            add(condition, 1);
    }
    std::sort(places.begin(), places.end(),
              [](const Place &a, const Place &b) { return a.offset < b.offset; });
    return places;
}

std::optional<RegisterMap::Segment> RegisterMap::find_segment(uint64_t offset) const
{
    const auto found = segments_.find(offset);
    return found == segments_.end() ? std::nullopt : std::optional(found->second);
}

std::vector<Place> RegisterMap::find(mreg_t first, uint32_t size) const
{
    std::vector<Place> places;
    const auto add = [&](Place place)
    {
        if (!places.empty() && places.back().end() == place.offset)
            places.back().size += place.size;
        else
            places.push_back(place);
    };
    for (uint32_t at = 0; at < size;)
    {
        const uint32_t current = uint32_t(first) + at;
        uint32_t length = size - at;
        auto next = moved_.upper_bound(mreg_t(current));
        if (next != moved_.end())
            length = std::min(length, uint32_t(next->first) - current);
        uint32_t offset = current;
        if (current >= first_extra)
            offset += extra_size;
        else
            length = std::min(length, first_extra - current);
        if (next != moved_.begin())
        {
            const auto &[start, place] = *std::prev(next);
            const uint32_t distance = current - uint32_t(start);
            if (distance < place.size)
            {
                offset = place.offset + distance;
                length = std::min(length, place.size - distance);
            }
        }
        add({offset, length});
        at += length;
    }
    return places;
}

std::optional<Place> RegisterMap::find(const std::string &name) const
{
    for (const Register &entry : registers_)
        if (entry.name == name)
            return entry.place;
    return std::nullopt;
}

std::optional<Place> RegisterMap::find_upper_half(Place place) const
{
    for (const Place &whole : list_ymm())
        if (Place{whole.offset, 16}.overlaps(place))
            return Place{whole.offset + 16, whole.size - 16};
    return std::nullopt;
}

std::optional<Place> RegisterMap::find_upper_word(Place place) const
{
    if (architecture_ != "x86-64" || place.size != 4)
        return std::nullopt;
    for (const Register &entry : registers_)
        if (entry.place.offset == place.offset && entry.place.size == 8 && entry.name[0] == 'r')
            return Place{place.offset + 4, 4};
    return std::nullopt;
}

Place RegisterMap::find_whole(Place place) const
{
    for (const Register &entry : registers_)
        if (entry.place.contains(place))
            return entry.place;
    return place;
}

std::vector<Place> RegisterMap::list_ymm() const
{
    std::vector<Place> places;
    for (const Register &entry : registers_)
        if (entry.name.rfind("ymm", 0) == 0)
            places.push_back(entry.place);
    return places;
}

std::vector<Place> RegisterMap::list_free() const
{
    std::vector<std::string> names{"cf", "zf", "sf", "of", "pf"};
    const auto add = [&](std::initializer_list<const char *> list)
    { names.insert(names.end(), list.begin(), list.end()); };
    const auto add_range = [&](const char *prefix, unsigned first, unsigned last)
    {
        for (unsigned number = first; number <= last; ++number)
            names.push_back(numbered(prefix, number));
    };
    std::vector<Place> places;
    const bool is_windows = inf_get_filetype() == f_PE;
    if (architecture_ == "x86-64")
    {
        add({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"});
        if (!is_windows)
            add({"rsi", "rdi"});
        add_range("ymm", 0, is_windows ? 5 : 15);
        // Windows keeps the lower halves of the others.
        for (unsigned number = 6; is_windows && number < 16; ++number)
            if (const std::optional<Place> place = find(numbered("ymm", number)))
                places.push_back({place->offset + 16, 16});
    }
    else if (architecture_ == "i386")
    {
        add({"eax", "ecx", "edx"});
        add_range("ymm", 0, 7);
    }
    else if (architecture_ == "aarch64")
    {
        add_range("x", 0, 18);
        add({"x30"});
        add_range("v", 0, 7);
        add_range("v", 16, 31);
        for (unsigned number = 8; number < 16; ++number)
            if (const std::optional<Place> place = find(numbered("v", number)))
                places.push_back({place->offset + 8, 8});
    }
    else if (architecture_ == "aarch32")
    {
        add_range("r", 0, 3);
        add({"r12", "lr"});
        add_range("d", 0, 7);
        add_range("d", 16, 31);
    }
    else
    {
        add({"ra"});
        add_range("t", 0, 6);
        add_range("a", 0, 7);
    }
    for (const std::string &name : names)
        if (const std::optional<Place> place = find(name))
            places.push_back(*place);
    return places;
}

std::vector<Place> RegisterMap::list_arguments() const
{
    std::vector<std::string> names;
    if (architecture_ == "x86-64")
        names = inf_get_filetype() == f_PE
                    ? std::vector<std::string>{"rcx", "rdx", "r8", "r9"}
                    : std::vector<std::string>{"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
    else if (architecture_ != "i386")
        for (unsigned number = 0; number < (architecture_ == "aarch32" ? 4u : 8u); ++number)
            names.push_back(numbered(architecture_ == "aarch64"   ? "x"
                                     : architecture_ == "aarch32" ? "r"
                                                                  : "a",
                                     number));
    std::vector<Place> places;
    for (const std::string &name : names)
        if (const std::optional<Place> place = find(name))
            places.push_back(*place);
    return places;
}

Place RegisterMap::result() const
{
    for (const char *name : {"rax", "eax", "x0", "r0", "a0"})
        if (const std::optional<Place> place = find(std::string(name)))
            return *place;
    return stack_pointer_;
}

bool RegisterMap::has(mreg_t first, uint32_t size) const
{
    for (const Place &place : find(first, size))
        if (std::none_of(registers_.begin(), registers_.end(),
                         [&](const Register &entry) { return entry.place.contains(place); }))
            return false;
    return true;
}

void RegisterMap::describe(Code &code, const std::map<mreg_t, uint32_t> &used) const
{
    code.architecture = architecture_;
    code.address_bits = address_bits_;
    code.stack_pointer = stack_pointer_.offset;
    code.registers = registers_;
    // Overlapping ones become one register.
    std::vector<std::pair<mreg_t, uint32_t>> others;
    for (const auto &[first, size] : used)
    {
        if (!others.empty() &&
            uint32_t(first) < uint32_t(others.back().first) + others.back().second)
        {
            auto &[start, length] = others.back();
            length = std::max(length, uint32_t(first) + size - uint32_t(start));
        }
        else
            others.emplace_back(first, size);
    }
    const rlist_t &temporaries = get_temp_regs().reg;
    for (const auto &[first, size] : others)
    {
        if (has(first, size))
            continue;
        qstring name;
        get_mreg_name(&name, first, int(size));
        // Hex-Rays has these for itself, too.
        const bool is_temporary = is_kreg(first) || temporaries.has(first);
        for (const Place &place : find(first, size))
            if (std::none_of(code.registers.begin(), code.registers.end(),
                             [&](const Register &entry) { return entry.place.overlaps(place); }))
                code.registers.push_back({place, name.c_str(), is_temporary});
    }
    std::sort(code.registers.begin(), code.registers.end(),
              [](const Register &a, const Register &b) { return a.place.offset < b.place.offset; });
    code.register_bytes = 0;
    for (const Register &entry : code.registers)
        code.register_bytes = std::max(code.register_bytes, entry.place.end());
}
} // namespace chernobog::symbolic
