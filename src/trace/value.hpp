#pragma once
#include "bytes.hpp"
#include <utility>
#include <variant>
#include <vector>

namespace chernobog::trace
{
// A result for programs and people. The command line, IDC and Python give the
// same results because all of them are made from such values.
class Value
{
  public:
    using List = std::vector<Value>;
    // The members keep their order.
    using Object = std::vector<std::pair<std::string, Value>>;

    // Something that the recording does not tell.
    Value() = default;
    static Value boolean(bool value) { return Value(Content(value)); }
    static Value number(uint64_t value) { return Value(Content(value)); }
    // A number with three decimal places.
    static Value thousandths(uint64_t value) { return Value(Content(Thousandths{value})); }
    static Value text(std::string value) { return Value(Content(std::move(value))); }
    // As text such as "0x401000", because JSON readers round large numbers.
    static Value address(uint64_t value);
    static Value bytes(Bytes bytes);
    static Value list(List items = {}) { return Value(Content(std::move(items))); }
    static Value object(Object members = {}) { return Value(Content(std::move(members))); }

    void push(Value item) { std::get<List>(content_).push_back(std::move(item)); }
    void set(std::string name, Value value)
    {
        std::get<Object>(content_).emplace_back(std::move(name), std::move(value));
    }
    bool is_missing() const { return std::holds_alternative<std::monostate>(content_); }
    // Null when this is something else.
    const bool *get_boolean() const { return std::get_if<bool>(&content_); }
    const uint64_t *get_number() const { return std::get_if<uint64_t>(&content_); }
    const std::string *get_text() const { return std::get_if<std::string>(&content_); }
    const List *items() const { return std::get_if<List>(&content_); }
    const Object *members() const { return std::get_if<Object>(&content_); }
    // Null when the object has no such member.
    const Value *find(const std::string &name) const;

    void append_json(std::string &out) const;
    std::string json() const;
    // On one line, with control characters replaced: "-" when it is missing,
    // "name=value name=value" for an object and "item; item" for a list, or
    // "item,item" for a list in an object.
    std::string plain() const;

  private:
    struct Thousandths
    {
        uint64_t count;

        std::string text() const;
    };
    using Content =
        std::variant<std::monostate, bool, uint64_t, Thousandths, std::string, List, Object>;
    explicit Value(Content content) : content_(std::move(content)) {}

    Content content_;
};
} // namespace chernobog::trace
