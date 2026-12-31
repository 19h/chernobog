#include "conventions.hpp"

namespace chernobog::trace
{
namespace
{
constexpr Convention system_v = {{"rdi", "rsi", "rdx", "rcx"}, "rax", 8};
constexpr Convention windows = {{"rcx", "rdx", "r8", "r9"}, "rax", 8};
constexpr Convention stack = {{"", "", "", ""}, "eax", 4};
constexpr Convention aarch64 = {{"x0", "x1", "x2", "x3"}, "x0", 8};
constexpr Convention aarch32 = {{"r0", "r1", "r2", "r3"}, "r0", 4};
constexpr Convention riscv64 = {{"x10", "x11", "x12", "x13"}, "x10", 8};
} // namespace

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
} // namespace chernobog::trace
