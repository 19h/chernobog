#include "shadow.hpp"
#include <algorithm>

namespace chernobog::trace::rxt
{
Shadow::Shadow() : table_(256) {}

void Shadow::clear()
{
    recent_.fill({});
    std::fill(table_.begin(), table_.end(), Entry{});
    used_ = 0;
}

Shadow::Entry &Shadow::probe(uint64_t number)
{
    const size_t mask = table_.size() - 1;
    size_t slot = size_t(number * 0x9e3779b97f4a7c15 >> 40) & mask;
    while (table_[slot].number != number && table_[slot].number != no_page)
        slot = (slot + 1) & mask;
    return table_[slot];
}

Shadow::Page *Shadow::find_in_table(uint64_t number)
{
    const Entry &entry = probe(number);
    if (entry.page)
        recent_[number % recent_size] = entry;
    return entry.page;
}

Shadow::Page &Shadow::add(uint64_t number)
{
    if (used_ * 2 >= table_.size())
    {
        std::vector<Entry> old(table_.size() * 2);
        old.swap(table_);
        for (const Entry &entry : old)
            if (entry.page)
                probe(entry.number) = entry;
    }
    if (used_ == pages_.size())
        pages_.push_back(std::make_unique<Page>());
    Page &page = *pages_[used_++];
    page.known.fill(0);
    page.forgotten.fill(0);
    const Entry entry{number, &page};
    probe(number) = entry;
    recent_[number % recent_size] = entry;
    return page;
}

bool Shadow::load_across(uint64_t address, unsigned size, uint64_t &value)
{
    uint64_t loaded = 0;
    for (unsigned index = 0; index < size; ++index)
    {
        const uint64_t at = address + index;
        const Page *page = find(at >> page_bits);
        const size_t offset = at & (page_size - 1);
        if (!page || !(page->known[offset / 64] >> (offset % 64) & 1))
            return false;
        loaded |= uint64_t(page->bytes[offset]) << (8 * index);
    }
    value = loaded;
    return true;
}

void Shadow::store_across(uint64_t address, unsigned size, uint64_t value)
{
    uint8_t bytes[8];
    store_little64(bytes, value);
    write(address, {bytes, size});
}

void Shadow::write(uint64_t address, Bytes bytes)
{
    for (const uint8_t byte : bytes)
    {
        Page &page = find_or_add(address >> page_bits);
        const size_t offset = address & (page_size - 1);
        page.bytes[offset] = byte;
        page.known[offset / 64] |= uint64_t(1) << (offset % 64);
        ++address;
    }
}

void Shadow::forget(uint64_t address, uint64_t length)
{
    const uint64_t last = length > ~address ? ~uint64_t(0) : address + length;
    for (const Entry &entry : table_)
    {
        if (!entry.page)
            continue;
        const uint64_t base = entry.number << page_bits;
        const uint64_t end =
            std::min(last, base > ~uint64_t(page_size) ? ~uint64_t(0) : base + page_size);
        const uint64_t begin = std::max(address, base);
        if (begin >= end)
            continue;
        PageBits range{};
        mark(range, size_t(begin - base), size_t(end - base));
        for (size_t word = 0; word < range.size(); ++word)
        {
            entry.page->forgotten[word] |= entry.page->known[word] & range[word];
            entry.page->known[word] &= ~range[word];
        }
    }
}
} // namespace chernobog::trace::rxt
