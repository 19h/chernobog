#pragma once
#include "spans.hpp"
#include <memory>
#include <optional>

namespace chernobog::trace::rxt
{
// The memory contents that a chunk has shown so far. It starts empty.
class Shadow
{
  public:
    Shadow();
    // Without these, a vector of `unique_ptr` claims that it can be copied, and
    // containers of a class with a shadow can try it when they grow.
    Shadow(Shadow &&) = default;
    Shadow &operator=(Shadow &&) = default;

    void clear();
    // The `size` bytes at `address`, one to eight, when all are known.
    bool load(uint64_t address, unsigned size, uint64_t &value)
    {
        const size_t offset = address & (page_size - 1);
        if (offset + 8 > page_size)
            return load_across(address, size, value);
        const Page *page = find(address >> page_bits);
        if (!page)
            return false;
        const uint64_t wanted = ~uint64_t(0) >> (64 - size);
        if ((known_from(*page, offset) & wanted) != wanted)
            return false;
        value = load_little64(page->bytes + offset) & (~uint64_t(0) >> (64 - 8 * size));
        return true;
    }
    // Puts the low `size` bytes of `value`, one to eight, at `address`.
    void store(uint64_t address, unsigned size, uint64_t value)
    {
        const size_t offset = address & (page_size - 1);
        if (offset + 8 > page_size)
            return store_across(address, size, value);
        Page &page = find_or_add(address >> page_bits);
        const uint64_t mask = ~uint64_t(0) >> (64 - 8 * size);
        uint8_t *target = page.bytes + offset;
        store_little64(target, (load_little64(target) & ~mask) | (value & mask));
        const uint64_t bits = ~uint64_t(0) >> (64 - size);
        const size_t word = offset / 64, bit = offset % 64;
        page.known[word] |= bits << bit;
        if (bit + size > 64)
            page.known[word + 1] |= bits >> (64 - bit);
    }
    void write(uint64_t address, Bytes bytes);
    // Forgets a range. It does not wrap around the end of the address space.
    void forget(uint64_t address, uint64_t length);
    std::optional<uint8_t> byte(uint64_t address)
    {
        uint64_t value = 0;
        if (!load(address, 1, value))
            return std::nullopt;
        return uint8_t(value);
    }
    // Calls `visit` with the number of each page, and its bytes that were known
    // at any time since everything was cleared.
    template <typename Visit> void each_page(Visit visit) const
    {
        for (const Entry &entry : table_)
        {
            if (!entry.page)
                continue;
            PageBits used = entry.page->forgotten;
            for (size_t word = 0; word < used.size(); ++word)
                used[word] |= entry.page->known[word];
            visit(entry.number, used);
        }
    }

  private:
    static constexpr size_t recent_size = 16;
    // No page has this number, because page numbers have 52 bits.
    static constexpr uint64_t no_page = ~uint64_t(0);

    struct Page
    {
        uint8_t bytes[page_size];
        PageBits known;
        // Bytes that were known and are not any more.
        PageBits forgotten;
    };
    struct Entry
    {
        uint64_t number = no_page;
        Page *page = nullptr;
    };

    // One bit for each of the eight bytes from `offset`, which lies at least
    // eight bytes before the end of the page.
    static uint64_t known_from(const Page &page, size_t offset)
    {
        const size_t word = offset / 64, bit = offset % 64;
        const uint64_t low = page.known[word] >> bit;
        return bit > 56 ? low | page.known[word + 1] << (64 - bit) : low;
    }
    Page *find(uint64_t number)
    {
        const Entry &recent = recent_[number % recent_size];
        return recent.number == number ? recent.page : find_in_table(number);
    }
    Page &find_or_add(uint64_t number)
    {
        Page *page = find(number);
        return page ? *page : add(number);
    }
    Entry &probe(uint64_t number);
    Page *find_in_table(uint64_t number);
    Page &add(uint64_t number);
    bool load_across(uint64_t address, unsigned size, uint64_t &value);
    void store_across(uint64_t address, unsigned size, uint64_t value);

    // Entries that were used last, by the low bits of the page number.
    std::array<Entry, recent_size> recent_;
    // An open-addressed table with a power of two as size.
    std::vector<Entry> table_;
    std::vector<std::unique_ptr<Page>> pages_;
    // Pages in use; the others wait for the next chunk.
    size_t used_ = 0;
};
} // namespace chernobog::trace::rxt
