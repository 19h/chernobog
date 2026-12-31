#include "ledger.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
using What = Claim::Kind;

// How many bytes of the database the claim is about, from its address on.
uint64_t size_of(const Claim &claim)
{
    if (claim.kind == What::memory)
        return claim.bytes.size();
    if (claim.kind == What::text)
        return claim.text.size();
    if (claim.kind == What::unreached)
        return claim.last - *claim.address + 1;
    return claim.code ? claim.code->bytes.size() : 1;
}

bool is_about(const Claim &claim, const AddressRange &bytes)
{
    const uint64_t size = size_of(claim);
    return claim.address && size && *claim.address <= bytes.last &&
           bytes.first <= *claim.address + (size - 1);
}
} // namespace

void ClaimLedger::begin(uint64_t function)
{
    drop(function);
    functions_[function].is_seen = true;
}

void ClaimLedger::specialize(uint64_t function) { functions_[function].is_special = true; }

void ClaimLedger::add(uint64_t function, Claim claim)
{
    Function &entry = functions_[function];
    // Memory is the same for all copies of the code.
    if (!entry.is_special || claim.kind == What::memory || claim.kind == What::text)
        add_to(entry, entry.claims, std::move(claim));
}

void ClaimLedger::add_lasting(uint64_t function, Claim claim)
{
    Function &entry = functions_[function];
    add_to(entry, entry.lasting, std::move(claim));
}

void ClaimLedger::add_to(Function &function, std::vector<Claim> &claims, Claim claim)
{
    const auto is_same = [&](const Claim &known)
    {
        return known.kind == claim.kind && known.address == claim.address &&
               known.place == claim.place && known.source == claim.source &&
               (claim.kind == What::equal ||
                (known.values == claim.values && known.mask == claim.mask &&
                 known.bytes == claim.bytes && known.text == claim.text &&
                 known.last == claim.last));
    };
    const auto same = std::find_if(claims.begin(), claims.end(), is_same);
    if (same != claims.end())
    {
        for (const uint64_t use : same->uses)
            if (std::find(claim.uses.begin(), claim.uses.end(), use) == claim.uses.end())
                claim.uses.push_back(use);
        *same = std::move(claim);
        return;
    }
    if (claims.size() >= most_in_function_ || count_ >= most_in_all_)
    {
        function.is_complete = false;
        return;
    }
    claims.push_back(std::move(claim));
    ++count_;
}

void ClaimLedger::drop(uint64_t function)
{
    const auto entry = functions_.find(function);
    if (entry == functions_.end())
        return;
    count_ -= entry->second.claims.size();
    entry->second.claims.clear();
    entry->second.is_seen = entry->second.is_special = false;
    entry->second.is_complete = true;
}

bool ClaimLedger::has(uint64_t function) const
{
    const auto entry = functions_.find(function);
    return entry != functions_.end() && entry->second.is_seen;
}

void ClaimLedger::forget(const AddressRange &bytes)
{
    const auto remove = [&](std::vector<Claim> &claims)
    {
        const auto end = std::remove_if(claims.begin(), claims.end(),
                                        [&](const Claim &claim) { return is_about(claim, bytes); });
        count_ -= size_t(claims.end() - end);
        claims.erase(end, claims.end());
    };
    for (auto &[address, function] : functions_)
    {
        remove(function.claims);
        remove(function.lasting);
    }
}

void ClaimLedger::clear()
{
    functions_.clear();
    count_ = 0;
}

ClaimCollection ClaimLedger::find(const std::vector<uint64_t> &functions) const
{
    ClaimCollection result;
    const auto add_function = [&](uint64_t address, const Function &function)
    {
        for (const std::vector<Claim> *const claims : {&function.lasting, &function.claims})
            for (const Claim &claim : *claims)
            {
                result.claims.push_back(claim);
                result.claims.back().function = address;
            }
        result.is_complete &= function.is_complete;
    };
    if (functions.empty())
        for (const auto &[address, function] : functions_)
            add_function(address, function);
    for (const uint64_t address : functions)
        if (const auto function = functions_.find(address); function != functions_.end())
            add_function(address, function->second);
    return result;
}
} // namespace chernobog::trace
