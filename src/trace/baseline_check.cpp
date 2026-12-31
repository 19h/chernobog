#include "baseline.hpp"
#include "common_images.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>

namespace chernobog::trace
{
namespace
{
enum class What : uint8_t
{
    image,
    end,
    code,
    call
};
enum class Result : uint8_t
{
    missing,
    added,
    changed,
    // One of the recordings does not have everything that ran.
    undecided,
    same
};
constexpr const char *what_names[] = {"image", "end", "code", "call"};
constexpr const char *result_names[] = {"missing", "new", "changed", "undecided", "same"};
constexpr size_t result_count = std::size(result_names);

// Something that is expected, or that was found, or both.
template <class Item> struct Pair
{
    const Item *expected = nullptr, *found = nullptr;

    const Item &any() const { return expected ? *expected : *found; }
};

struct Difference
{
    What what = What::code;
    Result result = Result::same;
    // Names of images.
    std::string name, target_name;
    std::optional<uint64_t> offset, end, target;
    uint64_t instructions = 0;
    Value expected, found;
    std::optional<uint64_t> event;
};

// Missing when nothing tells the version of the file.
Value describe_version(const rxt::Module &file)
{
    if (!file.identity.empty())
        return Value::text(to_hex(Bytes{file.identity.data(), file.identity.size()}));
    return file.digest ? Value::text(to_hex(Bytes{file.digest->data(), file.digest->size()}))
                       : Value();
}

class Checker
{
  public:
    Checker(const Baseline &expected, const Baseline &found, const BaselineOrder &order)
        : expected_(expected), found_(found), order_(order), partners_(expected.images.size()),
          numbers_(found.images.size())
    {
    }

    StateReport run()
    {
        check_ends();
        check_images();
        for (uint32_t image = 0; image < expected_.images.size(); ++image)
            if (partners_[image])
            {
                const Baseline::Image &one = expected_.images[image];
                const Baseline::Image &other = found_.images[*partners_[image]];
                check_code(one, other);
                if (expected_.has_calls && found_.has_calls)
                    check_calls(one, other);
            }
        StateReport report;
        report.facts = Value::object();
        report.facts.set("complete", Value::boolean(found_.is_complete));
        report.facts.set("baseline_complete", Value::boolean(expected_.is_complete));
        report.facts.set("calls_compared", Value::boolean(expected_.has_calls && found_.has_calls));
        for (const Result result :
             {Result::same, Result::missing, Result::added, Result::changed, Result::undecided})
            report.facts.set(result_names[size_t(result)], Value::number(totals_[size_t(result)]));
        report.facts.set("count", Value::number(count_));
        report.table = std::move(table_);
        return report;
    }

  private:
    // ---- Rows ----

    void add(const Difference &row, uint64_t items = 1)
    {
        totals_[size_t(row.result)] += items;
        if (row.result == Result::same)
            return;
        const uint64_t position = count_++;
        if (position < order_.from)
            return;
        if (table_.rows.size() == order_.limit)
        {
            if (table_.next.is_missing())
                table_.next = Value::number(position);
            return;
        }
        const auto text = [](const std::string &name)
        { return name.empty() ? Value() : Value::text(name); };
        const auto place = [](const std::optional<uint64_t> &offset)
        { return offset ? Value::address(*offset) : Value(); };
        Value &value = table_.rows.emplace_back(Value::object());
        value.set("what", Value::text(what_names[size_t(row.what)]));
        value.set("result", Value::text(result_names[size_t(row.result)]));
        value.set("name", text(row.name));
        value.set("offset", place(row.offset));
        value.set("end", place(row.end));
        value.set("instructions",
                  row.what == What::code ? Value::number(row.instructions) : Value());
        value.set("target_name", text(row.target_name));
        value.set("target_offset", place(row.target));
        value.set("expected", row.expected);
        value.set("found", row.found);
        value.set("event", row.event ? Value::number(*row.event) : Value());
    }

    Result decide(uint64_t expected, uint64_t found) const
    {
        Result result = Result::same;
        if (!found)
            result = Result::missing;
        else if (!expected)
            result = Result::added;
        else if (order_.compares_counts && expected != found)
            result = Result::changed;
        // The one that has less can only have it in a part that nobody has seen.
        const bool is_certain = expected < found ? expected_.is_complete : found_.is_complete;
        return result == Result::same || is_certain ? result : Result::undecided;
    }

    // ---- What is compared ----

    void check_ends()
    {
        const auto describe = [](const std::vector<std::string> &ends)
        {
            Value list = Value::list();
            for (const std::string &end : ends)
                list.push(Value::text(end));
            return list;
        };
        // A part of a recording has no end.
        if (expected_.ends.empty() || found_.ends.empty())
            return;
        Difference row;
        row.what = What::end;
        row.result = expected_.ends == found_.ends                 ? Result::same
                     : expected_.is_complete && found_.is_complete ? Result::changed
                                                                   : Result::undecided;
        row.expected = describe(expected_.ends);
        row.found = describe(found_.ends);
        add(row);
    }

    // The best partner of an expected image: the same file, or another version of it.
    std::pair<std::optional<uint32_t>, Match> find_partner(const rxt::Module &file) const
    {
        std::pair<std::optional<uint32_t>, Match> best(std::nullopt, Match::none);
        for (uint32_t image = 0; image < found_.images.size(); ++image)
            if (const Match match = match_modules(file, found_.images[image].file);
                !numbers_[image] && match > best.second)
                best = {image, match};
        return best;
    }

    void check_images()
    {
        // Those that are certainly the same must not become the other version of another one.
        for (const bool is_exact : {true, false})
            for (uint32_t image = 0; image < expected_.images.size(); ++image)
            {
                if (partners_[image])
                    continue;
                const rxt::Module &file = expected_.images[image].file;
                const auto [partner, match] = find_partner(file);
                if (is_exact && match <= Match::name)
                    continue;
                Difference row;
                row.what = What::image;
                row.name = file.path;
                row.expected = describe_version(file);
                if (partner)
                {
                    const rxt::Module &other = found_.images[*partner].file;
                    // Files without an identity can only be known by their names.
                    row.found = describe_version(other);
                    const bool is_known = !row.expected.is_missing() && !row.found.is_missing();
                    row.result = match == Match::name && is_known && !order_.by_name
                                     ? Result::changed
                                     : Result::same;
                    numbers_[*partner] = image;
                    // The offsets of another version mean something else.
                    if (row.result == Result::same)
                        partners_[image] = partner;
                }
                else
                    row.result = found_.is_complete ? Result::missing : Result::undecided;
                add(row);
            }
        if (!expected_.has_all_images)
            return;
        for (uint32_t image = 0; image < found_.images.size(); ++image)
            if (!numbers_[image])
            {
                const Baseline::Image &added = found_.images[image];
                Difference row;
                row.what = What::image;
                row.result = expected_.is_complete ? Result::added : Result::undecided;
                row.name = added.file.path;
                row.found = describe_version(added.file);
                if (!added.code.empty())
                    row.event = added.code.front().event;
                add(row);
            }
    }

    void check_code(const Baseline::Image &expected, const Baseline::Image &found)
    {
        Difference row;
        // Where the row would go on, if that is known.
        std::optional<uint64_t> next;
        const auto flush = [&]
        {
            if (row.instructions)
                add(row, row.instructions);
            row.instructions = 0;
        };
        join(expected.code, found.code,
             [&](const Pair<Baseline::Code> &pair)
             {
                 const Baseline::Code &code = pair.any();
                 const uint64_t before = pair.expected ? pair.expected->executions : 0,
                                now = pair.found ? pair.found->executions : 0;
                 const Result result = decide(before, now);
                 const bool goes_on =
                     row.instructions && row.result == result && next == code.offset &&
                     (result == Result::same ||
                      (*row.expected.get_number() == before && *row.found.get_number() == now));
                 if (!goes_on)
                 {
                     flush();
                     row = {};
                     row.what = What::code;
                     row.result = result;
                     row.name = expected.file.path;
                     row.offset = code.offset;
                     row.expected = Value::number(before);
                     row.found = Value::number(now);
                 }
                 if (pair.found && (!row.event || *pair.found->event < *row.event))
                     row.event = pair.found->event;
                 ++row.instructions;
                 next = code.size ? std::optional(code.offset + code.size) : std::nullopt;
                 row.end = next;
             });
        flush();
    }

    void check_calls(const Baseline::Image &expected, const Baseline::Image &found)
    {
        // The same numbers of images on both sides. Calls of others are not compared.
        std::vector<Baseline::Call> calls;
        for (Baseline::Call call : found.calls)
            if (const std::optional<uint32_t> image = numbers_[call.image];
                image && partners_[*image] == call.image)
            {
                call.image = *image;
                calls.push_back(call);
            }
        std::vector<Baseline::Call> wanted;
        for (const Baseline::Call &call : expected.calls)
            if (partners_[call.image])
                wanted.push_back(call);
        std::sort(calls.begin(), calls.end(), Order());
        std::sort(wanted.begin(), wanted.end(), Order());
        join(wanted, calls,
             [&](const Pair<Baseline::Call> &pair)
             {
                 const Baseline::Call &call = pair.any();
                 Difference row;
                 row.what = What::call;
                 row.name = expected.file.path;
                 row.offset = call.site;
                 row.target_name = expected_.images[call.image].file.path;
                 row.target = call.target;
                 const uint64_t before = pair.expected ? pair.expected->count : 0,
                                now = pair.found ? pair.found->count : 0;
                 row.result = decide(before, now);
                 row.expected = Value::number(before);
                 row.found = Value::number(now);
                 row.event = pair.found ? pair.found->event : std::nullopt;
                 add(row);
             });
    }

    struct Order
    {
        bool operator()(const Baseline::Code &one, const Baseline::Code &other) const
        {
            return one.offset < other.offset;
        }
        bool operator()(const Baseline::Call &one, const Baseline::Call &other) const
        {
            return std::tie(one.site, one.image, one.target) <
                   std::tie(other.site, other.image, other.target);
        }
    };
    // Calls `take` for everything that one of two ordered lists has.
    template <class Item, class Take>
    static void join(const std::vector<Item> &expected, const std::vector<Item> &found, Take take)
    {
        auto one = expected.begin();
        auto other = found.begin();
        const Order is_before;
        while (one != expected.end() || other != found.end())
        {
            Pair<Item> pair;
            const bool is_new =
                one == expected.end() || (other != found.end() && is_before(*other, *one));
            const bool is_gone =
                other == found.end() || (one != expected.end() && is_before(*one, *other));
            if (!is_new)
                pair.expected = &*one++;
            if (!is_gone)
                pair.found = &*other++;
            take(pair);
        }
    }

    const Baseline &expected_, &found_;
    const BaselineOrder order_;
    // For each expected image the same one that was found, and for each one that was found the
    // expected one, which can be another version of it.
    std::vector<std::optional<uint32_t>> partners_, numbers_;
    std::array<uint64_t, result_count> totals_ = {};
    uint64_t count_ = 0;
    Table table_{{"what", "result", "name", "offset", "end", "instructions", "target_name",
                  "target_offset", "expected", "found", "event"},
                 {},
                 {}};
};
} // namespace

StateReport check_baseline(const Baseline &expected, const Baseline &found,
                           const BaselineOrder &order)
{
    return Checker(expected, found, order).run();
}

bool is_different(const StateReport &report)
{
    for (const Result result : {Result::missing, Result::added, Result::changed})
        if (*report.facts.find(result_names[size_t(result)])->get_number())
            return true;
    return false;
}
} // namespace chernobog::trace
