#include "constants.hpp"
#include "common/warn_off.h"
#include <pro.h>
#include <bytes.hpp>
#include <fixup.hpp>
#include <nalt.hpp>
#include <segment.hpp>
#include "common/warn_on.h"
#include <algorithm>
#include <cstring>
#include <iterator>

namespace chernobog::symbolic
{
namespace
{
constexpr uint64_t most_bytes = 64 * 1024;

// The part of an ELF program that is read-only after the start. Its own header tells where that
// is. Only the loader writes there, and IDA has done the same.
//
// A static program has no loader. It fills this part itself, with numbers that the file does not
// have, and so does the loader in its own. Nothing is found for them.
std::optional<std::pair<ea_t, ea_t>> find_protected()
{
    if (inf_get_filetype() != f_ELF)
        return std::nullopt;
    const ea_t base = get_imagebase();
    uint8_t header[64];
    if (get_bytes(header, sizeof(header), base) != ssize_t(sizeof(header)) || std::memcmp(header,
                                                                                          "\x7f"
                                                                                          "ELF",
                                                                                          4) != 0)
        return std::nullopt;
    const bool is_long = header[4] == 2, is_big = header[5] == 2;
    const auto read = [&](const uint8_t *from, size_t size)
    {
        uint64_t value = 0;
        for (size_t at = 0; at < size; ++at)
            value |= uint64_t(from[is_big ? size - 1 - at : at]) << (8 * at);
        return value;
    };
    const size_t word = is_long ? 8 : 4, entry = is_long ? 56 : 32;
    const uint64_t first = read(header + (is_long ? 32 : 28), word);
    const uint64_t count = read(header + (is_long ? 56 : 44), 2);
    if (read(header + (is_long ? 54 : 42), 2) != entry || count > 256)
        return std::nullopt;
    std::vector<uint8_t> entries(size_t(count) * entry);
    if (get_bytes(entries.data(), ssize_t(entries.size()), base + ea_t(first)) !=
        ssize_t(entries.size()))
        return std::nullopt;
    constexpr uint64_t load = 1, dynamic = 2, interpreter = 3, protects = 0x6474e552;
    std::optional<uint64_t> start_of_file;
    std::optional<std::pair<uint64_t, uint64_t>> found, links;
    bool has_loader = false;
    for (size_t at = 0; at < entries.size(); at += entry)
    {
        const uint8_t *const here = entries.data() + at;
        const uint64_t type = read(here, 4), address = read(here + (is_long ? 16 : 8), word);
        const std::pair range(address, address + read(here + (is_long ? 40 : 20), word));
        if (type == load && read(here + (is_long ? 8 : 4), word) == 0)
            start_of_file = address;
        else if (type == protects)
            found = range;
        else if (type == dynamic)
            links = range;
        // The path of the loader.
        has_loader |= type == interpreter;
    }
    if (!start_of_file || !found)
        return std::nullopt;
    const uint64_t moved = uint64_t(base) - *start_of_file;
    // A library does not name the loader, but the libraries that it needs.
    if (!has_loader && links && links->second - links->first <= most_bytes)
    {
        std::vector<uint8_t> list(size_t(links->second - links->first));
        const ssize_t size = ssize_t(list.size());
        if (get_bytes(list.data(), size, ea_t(links->first + moved)) == size)
            for (size_t at = 0; at + 2 * word <= list.size(); at += 2 * word)
            {
                constexpr uint64_t end = 0, needed = 1;
                const uint64_t tag = read(list.data() + at, word);
                if (tag == end)
                    break;
                has_loader |= tag == needed;
            }
    }
    if (!has_loader)
        return std::nullopt;
    return std::pair(ea_t(found->first + moved), ea_t(found->second + moved));
}

bool idaapi begins_something(flags64_t flags, void *)
{
    return has_any_name(flags) || has_xref(flags) || is_code(flags);
}

class Collector
{
  public:
    Collector(Code &code, bool is_fixed) : code_(code), is_fixed_(is_fixed) {}

    void run()
    {
        for (const Block &block : code_.blocks)
        {
            for (const Step &step : block.steps)
                if (step.op == Op::address)
                    add_data(ea_t(step.value));
            if (block.end == Block::End::computed && !block.marks.empty())
                add_switch(ea_t(block.marks.back().address));
        }
        for (const auto &[start, end] : ranges_)
            copy(start, end);
    }

  private:
    // The end of the read-only part of the program around an address, or nothing.
    std::optional<ea_t> find_end_of_constants(ea_t address) const
    {
        const segment_t *const segment = getseg(address);
        if (!segment || segment->type == SEG_XTRN || (segment->perm & SEGPERM_READ) == 0)
            return std::nullopt;
        if ((segment->perm & SEGPERM_WRITE) == 0)
            return segment->end_ea;
        // Other sections in the same part have addresses that nobody knows before the start.
        qstring name;
        if (!protected_ || address < protected_->first || address >= protected_->second ||
            get_segm_name(&name, segment) <= 0 || !name.starts_with(".data.rel.ro"))
            return std::nullopt;
        return std::min(segment->end_ea, protected_->second);
    }

    void add_data(ea_t address)
    {
        const std::optional<ea_t> last = find_end_of_constants(address);
        if (!last || is_code(get_flags(address)))
            return;
        const ea_t most = ea_t(std::min<uint64_t>(*last, address + most_bytes));
        const ea_t next = next_that(address, most, begins_something);
        add(address, next == BADADDR ? most : next);
    }

    // The table with the targets, and the one with their numbers when there is one.
    void add_switch(ea_t jump)
    {
        switch_info_t found;
        if (get_switch_info(&found, jump) <= 0)
            return;
        const auto add_table = [&](ea_t start, uint64_t count, int size)
        {
            const std::optional<ea_t> last = find_end_of_constants(start);
            if (last && size > 0 && count <= most_bytes / uint64_t(size) &&
                count * uint64_t(size) <= *last - start)
                add(start, start + ea_t(count * uint64_t(size)));
        };
        add_table(found.jumps, uint64_t(std::max(found.get_jtable_size(), 0)),
                  found.get_jtable_element_size());
        if (found.is_indirect())
            add_table(found.values, found.ncases, found.get_vtable_element_size());
    }

    // Ranges that touch each other become one.
    void add(ea_t start, ea_t end)
    {
        if (start >= end)
            return;
        auto next = ranges_.upper_bound(end);
        while (next != ranges_.begin())
        {
            const auto before = std::prev(next);
            if (before->second < start)
                break;
            start = std::min(start, before->first);
            end = std::max(end, before->second);
            next = ranges_.erase(before);
        }
        ranges_.emplace(start, end);
    }

    void copy(ea_t start, ea_t end)
    {
        Constant constant;
        constant.address = start;
        constant.bytes.resize(size_t(end - start));
        const ea_t size = code_.address_bits / 8;
        const ssize_t count = ssize_t(end - start);
        // It fails when a byte has no value.
        if (get_bytes(constant.bytes.data(), count, start) != count)
            return;
        const auto read = [&](ea_t at)
        { return Number::from_bytes(constant.bytes.data() + size_t(at - start), size).low(); };
        for (ea_t at = get_next_fixup_ea(start > size ? start - size : 0);
             at != BADADDR && at < end; at = get_next_fixup_ea(at))
        {
            fixup_data_t fixup;
            const bool is_known = get_fixup(&fixup, at);
            if (is_known && at + ea_t(fixup.calc_size()) <= start)
                continue;
            // The loader changes other bytes, too, and nobody knows them.
            if (!is_known || ea_t(fixup.calc_size()) != size || at < start || at + size > end)
                return;
            constant.pointers[uint32_t(at - start)] = read(at);
        }
        if (is_fixed_)
            for (ea_t at = (start + size - 1) / size * size; at + size <= end; at += size)
                if (const uint64_t value = read(at); is_mapped(ea_t(value)))
                    constant.pointers[uint32_t(at - start)] = value;
        code_.constants.push_back(std::move(constant));
    }

    Code &code_;
    bool is_fixed_;
    const std::optional<std::pair<ea_t, ea_t>> protected_ = find_protected();
    std::map<ea_t, ea_t> ranges_;
};
} // namespace

void copy_constants(Code &code, bool is_fixed) { Collector(code, is_fixed).run(); }
} // namespace chernobog::symbolic
