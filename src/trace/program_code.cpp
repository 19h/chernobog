#include "program_code.hpp"
#include "claims.hpp"
#include <algorithm>

namespace chernobog::trace
{
CodeMatch compare_code(const rxt::Form &form, const DatabaseCode &code)
{
    const auto end = std::find(code.is_known.begin(), code.is_known.end(), false);
    const ptrdiff_t known = end - code.is_known.begin();
    return compare_code(form.bytes, {code.bytes.begin(), code.bytes.begin() + known},
                        code.is_fixed);
}

std::string DatabaseReader::name(uint64_t) { return ""; }

std::optional<uint64_t> DatabaseReader::find(const std::string &) { return std::nullopt; }

std::optional<Prototype> DatabaseReader::prototype(uint64_t) { return std::nullopt; }

FunctionText DatabaseReader::read_text(uint64_t)
{
    throw UnavailableError("there is no decompiler");
}

ClaimCollection DatabaseReader::claims(const std::vector<uint64_t> &, bool) { return {}; }

CodeMatch CodeComparer::compare(uint64_t address, const rxt::Form &form)
{
    read(address, form.bytes.size());
    return compare_code(form.bytes, bytes_, is_fixed_);
}

const DatabaseCode &CodeComparer::block(uint64_t number)
{
    const auto found = blocks_.find(number);
    if (found != blocks_.end())
        return found->second;
    return blocks_.emplace(number, database_.read(number * block_size, block_size)).first->second;
}

void CodeComparer::read(uint64_t address, size_t size)
{
    bytes_.clear();
    is_fixed_.clear();
    const DatabaseCode *code = nullptr;
    for (; size--; ++address)
    {
        const size_t offset = size_t(address % block_size);
        if (!code || !offset)
            code = &block(address / block_size);
        if (!code->is_known[offset])
            return;
        bytes_.push_back(code->bytes[offset]);
        is_fixed_.push_back(code->is_fixed[offset]);
    }
}

void AddressMatch::add(CodeMatch match, uint64_t executions)
{
    best = std::min(best, match);
    if (match == CodeMatch::same || match == CodeMatch::relocated)
        matching += executions;
}
} // namespace chernobog::trace
