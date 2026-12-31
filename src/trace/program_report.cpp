#include "program_report.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <iterator>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// In the order of `rxt::Isa`, which begins at 1.
constexpr const char *isa_names[] = {"x86-64",   "aarch64", "aarch32", "riscv64",
                                     "cortex-m", "hexagon", "ebpf"};
// In the order of `rxt::ImageFormat`.
constexpr const char *format_names[] = {nullptr, "elf", "mach-o", "pe", "dyld-cache"};

// The position of a name, some of which can be missing.
template <size_t count>
size_t find_name(const char *const (&names)[count], const std::string &name, const char *what)
{
    for (size_t at = 0; at < count; ++at)
        if (names[at] && name == names[at])
            return at;
    throw std::invalid_argument("\"" + name + "\" is no known " + what);
}

std::vector<uint8_t> read_bytes(Options &options, const std::string &name)
{
    const std::optional<std::string> text = options.text(name);
    if (!text)
        return {};
    std::optional<std::vector<uint8_t>> bytes = from_hex(*text);
    if (!bytes)
        throw std::invalid_argument("\"" + name + "\" must be bytes in hexadecimal");
    return std::move(*bytes);
}
} // namespace

const char *name_of(rxt::Isa isa) { return isa_names[uint8_t(isa) - 1]; }

Value describe_format(rxt::ImageFormat format)
{
    const char *const name = format_names[uint8_t(format)];
    return name ? Value::text(name) : Value();
}

Value describe_program(const DatabaseImage &program)
{
    Value isas = Value::list();
    for (const rxt::Isa isa : program.isas)
        isas.push(Value::text(name_of(isa)));
    Value value = Value::object();
    value.set("name", Value::text(program.name));
    value.set("format", describe_format(program.format));
    value.set("architectures", std::move(isas));
    value.set("base", Value::address(program.base));
    value.set("size", Value::address(program.size));
    value.set("identity", program.identity.empty()
                              ? Value()
                              : Value::bytes({program.identity.data(), program.identity.size()}));
    value.set("digest",
              program.digest ? Value::bytes({program.digest->data(), sizeof(Digest)}) : Value());
    return value;
}

DatabaseImage read_program(Options &options)
{
    DatabaseImage program;
    program.name = options.text("name").value_or("");
    if (const std::optional<std::string> format = options.text("format"))
        program.format = rxt::ImageFormat(find_name(format_names, *format, "format of programs"));
    for (const std::string &name : options.texts("architectures"))
        program.isas.push_back(rxt::Isa(find_name(isa_names, name, "architecture") + 1));
    const std::optional<uint64_t> base = options.number("base"), size = options.number("size");
    if (!base || !size || program.isas.empty())
        throw std::invalid_argument("a program needs \"base\", \"size\" and \"architectures\"");
    program.base = *base;
    program.size = *size;
    program.identity = read_bytes(options, "identity");
    const std::vector<uint8_t> digest = read_bytes(options, "digest");
    if (!digest.empty() && digest.size() != sizeof(Digest))
        throw std::invalid_argument("\"digest\" must have 32 bytes");
    if (!digest.empty())
        std::copy(digest.begin(), digest.end(), program.digest.emplace().begin());
    options.finish();
    return program;
}
} // namespace chernobog::trace
