#include "allocators.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
constexpr uint8_t none = AllocatorRule::none;

constexpr AllocatorRule allocate(uint8_t size, uint8_t count = none)
{
    return {AllocatorRule::Kind::allocate, size, count, none};
}
constexpr AllocatorRule resize(uint8_t pointer, uint8_t size, uint8_t count = none)
{
    return {AllocatorRule::Kind::resize, size, count, pointer};
}
constexpr AllocatorRule release(uint8_t pointer)
{
    return {AllocatorRule::Kind::release, none, none, pointer};
}

struct Entry
{
    const char *name;
    AllocatorRule rule;
};
constexpr Entry entries[] = {
    // C
    {"malloc", allocate(0)},
    {"calloc", allocate(1, 0)},
    {"realloc", resize(0, 1)},
    {"reallocf", resize(0, 1)},
    {"reallocarray", resize(0, 2, 1)},
    {"recallocarray", resize(0, 3, 2)},
    {"memalign", allocate(1)},
    {"aligned_alloc", allocate(1)},
    {"valloc", allocate(0)},
    {"pvalloc", allocate(0)},
    {"free", release(0)},
    {"cfree", release(0)},
    {"free_sized", release(0)},
    {"free_aligned_sized", release(0)},
    {"__libc_malloc", allocate(0)},
    {"__libc_calloc", allocate(1, 0)},
    {"__libc_realloc", resize(0, 1)},
    {"__libc_memalign", allocate(1)},
    {"__libc_free", release(0)},
    // C++. The names of all variants begin like this.
    {"_Znwm", allocate(0)},
    {"_Znam", allocate(0)},
    {"_Znwj", allocate(0)},
    {"_Znaj", allocate(0)},
    {"_ZnwmRKSt9nothrow_t", allocate(0)},
    {"_ZnamRKSt9nothrow_t", allocate(0)},
    {"_ZnwjRKSt9nothrow_t", allocate(0)},
    {"_ZnajRKSt9nothrow_t", allocate(0)},
    {"_ZnwmSt11align_val_t", allocate(0)},
    {"_ZnamSt11align_val_t", allocate(0)},
    {"_ZnwmSt11align_val_tRKSt9nothrow_t", allocate(0)},
    {"_ZnamSt11align_val_tRKSt9nothrow_t", allocate(0)},
    {"_ZdlPv", release(0)},
    {"_ZdaPv", release(0)},
    {"_ZdlPvm", release(0)},
    {"_ZdaPvm", release(0)},
    {"_ZdlPvj", release(0)},
    {"_ZdaPvj", release(0)},
    {"_ZdlPvRKSt9nothrow_t", release(0)},
    {"_ZdaPvRKSt9nothrow_t", release(0)},
    {"_ZdlPvSt11align_val_t", release(0)},
    {"_ZdaPvSt11align_val_t", release(0)},
    {"_ZdlPvmSt11align_val_t", release(0)},
    {"_ZdaPvmSt11align_val_t", release(0)},
    {"??2@YAPEAX_K@Z", allocate(0)},
    {"??_U@YAPEAX_K@Z", allocate(0)},
    {"??2@YAPAXI@Z", allocate(0)},
    {"??_U@YAPAXI@Z", allocate(0)},
    {"??3@YAXPEAX@Z", release(0)},
    {"??3@YAXPEAX_K@Z", release(0)},
    {"??_V@YAXPEAX@Z", release(0)},
    {"??_V@YAXPEAX_K@Z", release(0)},
    {"??3@YAXPAX@Z", release(0)},
    {"??3@YAXPAXI@Z", release(0)},
    {"??_V@YAXPAX@Z", release(0)},
    {"??_V@YAXPAXI@Z", release(0)},
    // Windows
    {"HeapAlloc", allocate(2)},
    {"HeapReAlloc", resize(2, 3)},
    {"HeapFree", release(2)},
    {"RtlAllocateHeap", allocate(2)},
    {"RtlReAllocateHeap", resize(2, 3)},
    {"RtlFreeHeap", release(2)},
    {"GlobalAlloc", allocate(1)},
    {"GlobalReAlloc", resize(0, 1)},
    {"GlobalFree", release(0)},
    {"LocalAlloc", allocate(1)},
    {"LocalReAlloc", resize(0, 1)},
    {"LocalFree", release(0)},
    {"CoTaskMemAlloc", allocate(0)},
    {"CoTaskMemRealloc", resize(0, 1)},
    {"CoTaskMemFree", release(0)},
    {"_malloc_base", allocate(0)},
    {"_calloc_base", allocate(1, 0)},
    {"_realloc_base", resize(0, 1)},
    {"_free_base", release(0)},
    {"_malloc_dbg", allocate(0)},
    {"_calloc_dbg", allocate(1, 0)},
    {"_realloc_dbg", resize(0, 1)},
    {"_free_dbg", release(0)},
    {"_aligned_malloc", allocate(0)},
    {"_aligned_realloc", resize(0, 1)},
    {"_aligned_free", release(0)},
    {"ExAllocatePool", allocate(1)},
    {"ExAllocatePoolWithTag", allocate(1)},
    {"ExAllocatePool2", allocate(1)},
    {"ExFreePool", release(0)},
    {"ExFreePoolWithTag", release(0)},
    // macOS
    {"malloc_zone_malloc", allocate(1)},
    {"malloc_zone_calloc", allocate(2, 1)},
    {"malloc_zone_realloc", resize(1, 2)},
    {"malloc_zone_free", release(1)},
    {"malloc_type_malloc", allocate(0)},
    {"malloc_type_calloc", allocate(1, 0)},
    {"malloc_type_realloc", resize(0, 1)},
    {"malloc_type_free", release(0)},
    // Linux
    {"kmalloc", allocate(0)},
    {"kzalloc", allocate(0)},
    {"__kmalloc", allocate(0)},
    {"__kmalloc_noprof", allocate(0)},
    {"__kmalloc_node", allocate(0)},
    {"kmalloc_trace", allocate(2)},
    {"__kmalloc_cache_noprof", allocate(2)},
    {"krealloc", resize(0, 1)},
    {"krealloc_noprof", resize(0, 1)},
    {"kfree", release(0)},
    {"kfree_sensitive", release(0)},
    {"kmem_cache_alloc", allocate(none)},
    {"kmem_cache_alloc_noprof", allocate(none)},
    {"kmem_cache_free", release(1)},
    {"vmalloc", allocate(0)},
    {"vmalloc_noprof", allocate(0)},
    {"vzalloc", allocate(0)},
    {"vzalloc_noprof", allocate(0)},
    {"vfree", release(0)},
    {"kvfree", release(0)},
};

// The registers that have the first arguments, and the one with the result.
struct Convention
{
    const char *arguments[4];
    const char *result;
    uint32_t size;
};
constexpr Convention system_v = {{"rdi", "rsi", "rdx", "rcx"}, "rax", 8};
constexpr Convention windows = {{"rcx", "rdx", "r8", "r9"}, "rax", 8};
constexpr Convention stack = {{"", "", "", ""}, "eax", 4};
constexpr Convention aarch64 = {{"x0", "x1", "x2", "x3"}, "x0", 8};
constexpr Convention aarch32 = {{"r0", "r1", "r2", "r3"}, "r0", 4};
constexpr Convention riscv64 = {{"x10", "x11", "x12", "x13"}, "x10", 8};

const Convention *find_convention(rxt::Isa isa, uint8_t mode, bool is_windows)
{
    switch (isa)
    {
    case rxt::Isa::x86_64:
        return mode == 32 ? &stack : mode != 64 ? nullptr : is_windows ? &windows : &system_v;
    case rxt::Isa::aarch64:
        return &aarch64;
    case rxt::Isa::aarch32:
        return &aarch32;
    case rxt::Isa::riscv64:
        return &riscv64;
    default:
        return nullptr;
    }
}
} // namespace

const char *name_of(AllocatorRule::Kind kind)
{
    constexpr const char *names[] = {"allocate", "resize", "release"};
    return names[size_t(kind)];
}

std::optional<AllocatorRule> find_allocator(const std::string &name)
{
    const auto found = std::find_if(std::begin(entries), std::end(entries),
                                    [&](const Entry &entry) { return name == entry.name; });
    return found == std::end(entries) ? std::nullopt : std::optional<AllocatorRule>(found->rule);
}

const std::vector<std::pair<std::string, std::string>> &allocator_spellings()
{
    static const std::vector<std::pair<std::string, std::string>> spellings = []
    {
        std::vector<std::pair<std::string, std::string>> result;
        for (const Entry &entry : entries)
            // Formats put an underscore before names, and disassemblers mark stubs, and
            // further functions with the same name.
            for (const char *const prefix : {"", "_", "__", ".", "._", "j_", "j__"})
                for (const char *const suffix : {"", "_0", "_1"})
                    if (!*suffix || *entry.name != '?')
                        result.emplace_back(std::string(prefix) + entry.name + suffix, entry.name);
        return result;
    }();
    return spellings;
}

std::optional<Prototype> allocator_prototype(const AllocatorRule &rule, rxt::Isa isa, uint8_t mode,
                                             bool is_windows)
{
    const Convention *const convention = find_convention(isa, mode, is_windows);
    if (!convention)
        return std::nullopt;
    Prototype prototype;
    prototype.arguments.resize(std::size(convention->arguments));
    for (size_t at = 0; at < std::size(convention->arguments); ++at)
    {
        if (at != rule.size && at != rule.count && at != rule.pointer)
            continue;
        Parameter &argument = prototype.arguments[at];
        argument.size = convention->size;
        argument.place = convention->arguments[at];
        if (argument.place.empty())
            argument.stack = at * convention->size;
    }
    if (rule.kind != AllocatorRule::Kind::release)
    {
        prototype.result.emplace();
        prototype.result->size = convention->size;
        prototype.result->place = convention->result;
    }
    return prototype;
}
} // namespace chernobog::trace
