#pragma once
#include "page.hpp"
#include "rule.hpp"
#include <algorithm>
#include <memory>
#include <vector>

namespace chernobog::trace::rxt
{
// How an instruction can continue.
enum class Flow : uint8_t
{
    unknown,
    sequential,
    jump,
    conditional_jump,
    indirect_jump,
    call,
    indirect_call,
    ret,
    system
};

struct AccessShape
{
    bool write = false;
    // At most 64 bytes.
    uint8_t size = 0;

    // Number of 64-bit values that the access carries.
    unsigned units() const { return (size + 7u) / 8; }
    // Bytes in one of them.
    uint8_t unit_size(unsigned unit) const
    {
        const unsigned left = size - 8 * unit;
        return uint8_t(left < 8 ? left : 8);
    }
};

enum class SlotKind : uint8_t
{
    address,
    data,
    cell
};

// What a value of a form is.
struct Slot
{
    SlotKind kind = SlotKind::address;
    // Of an access and its data.
    uint8_t access = 0, unit = 0;
    // Of a register.
    uint16_t cell = 0;
};

// The mode of an instruction when the source of a recording did not tell it.
constexpr uint8_t unknown_mode = 0xff;

// Elements that belong to someone else.
template <typename T> class List
{
  public:
    List() = default;
    List(const T *data, size_t size) : data_(data), size_(uint32_t(size)) {}
    // They must outlive the list.
    List(const std::vector<T> &elements) : List(elements.data(), elements.size()) {}

    const T *data() const { return data_; }
    size_t size() const { return size_; }
    bool empty() const { return !size_; }
    const T *begin() const { return data_; }
    const T *end() const { return data_ + size_; }
    const T &operator[](size_t index) const { return data_[index]; }

    friend bool operator==(const List &left, const List &right)
    {
        return std::equal(left.begin(), left.end(), right.begin(), right.end());
    }
    friend bool operator<(const List &left, const List &right)
    {
        return std::lexicographical_compare(left.begin(), left.end(), right.begin(), right.end());
    }

  private:
    const T *data_ = nullptr;
    uint32_t size_ = 0;
};

// A static instruction together with the effects of some of its executions.
// `Sequence` has its parts.
template <template <typename> class Sequence> struct BasicForm
{
    uint64_t address = 0;
    // Execution mode of the architecture, such as Thumb.
    uint8_t mode = 0;
    Flow flow = Flow::unknown;
    Sequence<uint8_t> bytes;
    Sequence<AccessShape> accesses;
    Sequence<uint16_t> cells;
    // One for every slot.
    Sequence<Rule> rules;

    // Visits what the values of the form are, in their order: for each access its
    // address and its data, then the changed cells.
    template <typename Visit> void each_slot(Visit visit) const
    {
        for (size_t access = 0; access < accesses.size(); ++access)
        {
            Slot slot;
            slot.access = uint8_t(access);
            visit(slot);
            slot.kind = SlotKind::data;
            for (unsigned unit = 0; unit < accesses[access].units(); ++unit)
            {
                slot.unit = uint8_t(unit);
                visit(slot);
            }
        }
        Slot slot;
        slot.kind = SlotKind::cell;
        for (const uint16_t cell : cells)
        {
            slot.cell = cell;
            visit(slot);
        }
    }
};

// A form of a recording. Its parts belong to `Forms`.
using Form = BasicForm<List>;

template <typename T> using Elements = std::vector<T>;
// A form that will be written.
using NewForm = BasicForm<Elements>;

// The forms of one code page and what they consist of.
struct FormPage
{
    std::vector<Form> forms;
    std::vector<uint8_t> bytes;
    std::vector<AccessShape> accesses;
    std::vector<uint16_t> cells;
    std::vector<Rule> rules;

    FormPage() = default;
    FormPage(FormPage &&) = default;
    FormPage &operator=(FormPage &&) = default;

    // Reads them for an architecture with `cells` cells.
    static FormPage decode(const Page &page, size_t cells);
};

// The forms of a lane in the order of their numbers. They belong to `AllForms`.
class Forms
{
  public:
    size_t size() const { return size_; }
    bool empty() const { return !size_; }
    const Form &operator[](size_t number) const;
    // Calls `visit` with the number of every form at the addresses from `first` to
    // `last`, and with the form. They have no particular order.
    template <typename Visit> void each_at(uint64_t first, uint64_t last, Visit visit) const;

    class Iterator
    {
      public:
        Iterator(const Forms &forms, size_t number) : forms_(&forms), number_(number) {}
        const Form &operator*() const { return (*forms_)[number_]; }
        Iterator &operator++()
        {
            ++number_;
            return *this;
        }
        bool operator!=(const Iterator &other) const { return number_ != other.number_; }

      private:
        const Forms *forms_;
        size_t number_;
    };
    Iterator begin() const { return {*this, 0}; }
    Iterator end() const { return {*this, size_}; }

  private:
    friend class AllForms;
    struct Block;
    const Block *block_ = nullptr;
    size_t size_ = 0;
};

// What a lane adds to the forms of its origin.
struct Forms::Block
{
    Forms origin;
    std::vector<Form> forms;
    // Positions in `forms`, in ascending order of the addresses.
    std::vector<uint32_t> by_address;
    // What the forms consist of.
    std::vector<FormPage> pages;
};

inline const Form &Forms::operator[](size_t number) const
{
    const Block *block = block_;
    while (number < block->origin.size_)
        block = block->origin.block_;
    return block->forms[number - block->origin.size_];
}

template <typename Visit> void Forms::each_at(uint64_t first, uint64_t last, Visit visit) const
{
    for (Forms part = *this; part.size_;)
    {
        const Block &block = *part.block_;
        const size_t base = block.origin.size_;
        auto at = std::lower_bound(block.by_address.begin(), block.by_address.end(), first,
                                   [&](uint32_t position, uint64_t wanted)
                                   { return block.forms[position].address < wanted; });
        for (; at != block.by_address.end() && block.forms[*at].address <= last; ++at)
            if (base + *at < part.size_)
                visit(base + *at, block.forms[*at]);
        const size_t rest = std::min(part.size_, base);
        part = block.origin;
        part.size_ = rest;
    }
}

// The forms of all lanes. A lane shares those of its origin, because a recording can
// have many lanes of the same program.
class AllForms
{
  public:
    explicit AllForms(size_t lanes) : lanes_(lanes) {}

    // `lane` is a position in `Recording::lanes`. The result can be used as long as
    // this object, also after it was moved.
    const Forms &lane(size_t lane) const { return lanes_[lane]; }
    // Sets those of a lane that has no origin.
    void set(size_t lane, std::vector<FormPage> pages) { add(lane, {}, std::move(pages)); }
    // Sets those of a lane that starts with the first `count` ones of another lane,
    // which was set before and has as many.
    void set(size_t lane, std::vector<FormPage> pages, size_t origin, size_t count)
    {
        Forms inherited = lanes_[origin];
        inherited.size_ = count;
        add(lane, inherited, std::move(pages));
    }
    // Must follow after all lanes were set. Until then, only the sizes can be used.
    void finish();

  private:
    void add(size_t lane, const Forms &origin, std::vector<FormPage> pages);

    std::vector<std::unique_ptr<Forms::Block>> blocks_;
    std::vector<Forms> lanes_;
};

// A code page with the forms from number `base` on. Their rules can only be
// `Op::stored` and `Op::memory`.
PageBuilder encode_forms(uint32_t lane, const std::vector<NewForm> &forms, size_t base);
} // namespace chernobog::trace::rxt
