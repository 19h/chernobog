#include "baseline.hpp"
#include "comparison.hpp"
#include "program_report.hpp"
#include "report.hpp"
#include "value_mapper.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
constexpr uint64_t baseline_schema = 1;

// ---- What a recording has ----

std::vector<std::string> find_ends(const Store &store, Progress *progress)
{
    std::vector<std::string> ends;
    for (const rxt::Lane &lane : store.recording().lanes())
        ends.emplace_back(name_of(lane.end ? lane.end->reason : rxt::EndReason::unknown));
    for (const AddressSpace &space : store.history(progress).spaces())
        if (const auto *const process = std::get_if<AddressSpace::OfProcess>(&space.owner);
            process && process->ending)
            ends.push_back((process->ending->is_killed ? "killed " : "exited ") +
                           std::to_string(process->ending->status));
    std::sort(ends.begin(), ends.end());
    return ends;
}

// The images of a comparison in which something ran, or which something called, and their
// numbers in a baseline.
class ImageList
{
  public:
    ImageList(const CommonImages &all, const std::optional<std::vector<uint32_t>> &wanted,
              Baseline &baseline)
        : all_(all), numbers_(all.list().size()), is_wanted_(all.list().size(), !wanted),
          baseline_(baseline)
    {
        if (!wanted)
            return;
        for (const uint32_t image : *wanted)
            is_wanted_[all.find(0, image)] = true;
    }

    // Null for images that are not wanted, and for code outside of all images.
    Baseline::Image *find(uint32_t image)
    {
        const std::optional<uint32_t> number = this->number(image);
        return number ? &baseline_.images[*number] : nullptr;
    }
    std::optional<uint32_t> number(uint32_t image)
    {
        if (image == CommonPlace::outside)
            return std::nullopt;
        if (!is_wanted_[image])
        {
            baseline_.has_all_images = false;
            return std::nullopt;
        }
        if (!numbers_[image])
        {
            numbers_[image] = uint32_t(baseline_.images.size());
            rxt::Module &file = baseline_.images.emplace_back().file;
            file = all_.list()[image].module;
            file.base = file.preferred;
            file.path = file_name(file.path);
        }
        return numbers_[image];
    }

  private:
    const CommonImages &all_;
    std::vector<std::optional<uint32_t>> numbers_;
    std::vector<bool> is_wanted_;
    Baseline &baseline_;
};

// ---- As a file ----

Value describe_file(const Baseline::Image &image, rxt::Isa isa)
{
    DatabaseImage file;
    file.format = image.file.format;
    file.name = image.file.path;
    file.digest = image.file.digest;
    file.identity = image.file.identity;
    file.isas = {isa};
    file.base = image.file.preferred;
    file.size = image.file.size;
    return describe_program(file);
}

// Neighbours that ran equally often.
std::vector<Value> describe_code(const std::vector<Baseline::Code> &code)
{
    std::vector<Value> runs;
    for (size_t at = 0; at < code.size();)
    {
        Value sizes = Value::list();
        const Baseline::Code &first = code[at];
        uint64_t next = first.offset;
        for (;
             at < code.size() && code[at].offset == next && code[at].executions == first.executions;
             ++at)
        {
            sizes.push(Value::number(code[at].size));
            next += code[at].size;
            // Nobody knows where the next one is.
            if (!code[at].size)
            {
                ++at;
                break;
            }
        }
        Value &run = runs.emplace_back(Value::object());
        run.set("offset", Value::address(first.offset));
        run.set("sizes", std::move(sizes));
        run.set("executions", Value::number(first.executions));
    }
    return runs;
}

std::vector<Value> describe_calls(const std::vector<Baseline::Call> &calls)
{
    std::vector<Value> list;
    for (const Baseline::Call &call : calls)
    {
        Value &row = list.emplace_back(Value::object());
        row.set("site", Value::address(call.site));
        row.set("image", Value::number(call.image));
        row.set("target", Value::address(call.target));
        row.set("count", Value::number(call.count));
    }
    return list;
}

void append_lines(std::string &out, const std::vector<Value> &items)
{
    out += '[';
    for (size_t at = 0; at < items.size(); ++at)
    {
        out += at ? ",\n" : "\n";
        items[at].append_json(out);
    }
    out += "\n]";
}

uint64_t read_number(Options &options, const std::string &name)
{
    const std::optional<uint64_t> number = options.number(name);
    if (!number)
        throw std::invalid_argument("\"" + name + "\" is missing");
    return *number;
}

std::vector<Baseline::Code> read_code(std::vector<Options> runs)
{
    std::vector<Baseline::Code> code;
    for (Options &run : runs)
    {
        uint64_t offset = read_number(run, "offset");
        const uint64_t executions = read_number(run, "executions");
        for (const uint64_t size : run.numbers("sizes"))
        {
            if (size > longest_instruction)
                throw std::invalid_argument("no instruction has " + std::to_string(size) +
                                            " bytes");
            code.push_back({offset, uint32_t(size), executions, std::nullopt});
            offset += size;
        }
        run.finish();
    }
    if (!std::is_sorted(code.begin(), code.end(),
                        [](const Baseline::Code &one, const Baseline::Code &other)
                        { return one.offset <= other.offset; }))
        throw std::invalid_argument("the code is not in the order of its offsets");
    return code;
}

std::vector<Baseline::Call> read_calls(std::vector<Options> rows, size_t images)
{
    std::vector<Baseline::Call> calls;
    for (Options &row : rows)
    {
        Baseline::Call &call = calls.emplace_back();
        call.site = read_number(row, "site");
        call.target = read_number(row, "target");
        call.count = read_number(row, "count");
        const uint64_t image = read_number(row, "image");
        if (image >= images)
            throw std::invalid_argument("there is no image " + std::to_string(image));
        call.image = uint32_t(image);
        row.finish();
    }
    return calls;
}
} // namespace

Baseline find_baseline(const Store &store, const Filter &scope,
                       const std::optional<std::vector<uint32_t>> &images, Progress *progress)
{
    check_modules(store, progress);
    // A comparison already finds everything by images. Both sides are the same.
    const ComparedPart part{0, scope};
    const Comparison comparison({{&store, nullptr}}, {{{part}, {part}}}, false, progress);
    Baseline baseline;
    baseline.isa = store.recording().config().architecture.isa;
    if (scope == Filter())
        baseline.ends = find_ends(store, progress);
    baseline.is_complete = comparison.is_complete(progress)[0];
    ImageList list(comparison.places().images(), images, baseline);
    for (const ComparedCode &entry : comparison.code(progress))
        if (Baseline::Image *const image = list.find(entry.address.image))
        {
            const SideCount &count = entry.sides[0];
            const uint32_t size = uint32_t(comparison.places().get(entry.place).form->bytes.size());
            std::vector<Baseline::Code> &code = image->code;
            // Different code at an address follows each other.
            if (code.empty() || code.back().offset != entry.address.address)
                code.push_back({entry.address.address, size, count.count, count.event});
            else
            {
                code.back().size = std::max(code.back().size, size);
                code.back().executions += count.count;
                code.back().event = std::min(code.back().event, std::optional(count.event));
            }
        }
    try
    {
        for (const ComparedCall &entry : comparison.calls(progress).calls)
        {
            const std::optional<uint32_t> target = list.number(entry.target.image);
            Baseline::Image *const image = list.find(entry.site.image);
            if (image && target)
                image->calls.push_back({entry.site.address, *target, entry.target.address,
                                        entry.sides[0].count, entry.sides[0].event});
        }
        baseline.has_calls = true;
    }
    catch (const UnavailableError &)
    {
        // Some recordings do not tell which instruction follows another one.
    }
    return baseline;
}

std::string write_baseline(const Baseline &baseline)
{
    Value start = Value::object(), ends = Value::list();
    for (const std::string &end : baseline.ends)
        ends.push(Value::text(end));
    start.set("baseline_schema", Value::number(baseline_schema));
    start.set("complete", Value::boolean(baseline.is_complete));
    start.set("all_images", Value::boolean(baseline.has_all_images));
    start.set("calls", Value::boolean(baseline.has_calls));
    start.set("ends", std::move(ends));
    std::string out = start.json();
    // The closing bracket.
    out.pop_back();
    out += ",\n\"images\":[";
    for (size_t at = 0; at < baseline.images.size(); ++at)
    {
        const Baseline::Image &image = baseline.images[at];
        out += at ? ",\n{\"file\":" : "\n{\"file\":";
        describe_file(image, baseline.isa).append_json(out);
        out += ",\n\"program\":";
        out += image.file.is_program ? "true" : "false";
        out += ",\"code\":";
        append_lines(out, describe_code(image.code));
        out += ",\"calls\":";
        append_lines(out, describe_calls(image.calls));
        out += '}';
    }
    out += "\n]}\n";
    return out;
}

Baseline read_baseline(const std::string &json)
{
    Options options(json);
    const std::optional<uint64_t> schema = options.number("baseline_schema");
    if (!schema)
        throw std::invalid_argument("this is no baseline, which has a \"baseline_schema\"");
    if (*schema != baseline_schema)
        throw std::invalid_argument("the baseline needs another version of this program");
    Baseline baseline;
    baseline.is_complete = options.flag("complete");
    baseline.has_all_images = options.flag("all_images");
    baseline.has_calls = options.flag("calls");
    baseline.ends = options.texts("ends");
    std::sort(baseline.ends.begin(), baseline.ends.end());
    std::vector<Options> images = options.objects("images");
    options.finish();
    for (size_t at = 0; at < images.size(); ++at)
        try
        {
            Baseline::Image &image = baseline.images.emplace_back();
            std::optional<Options> description = images[at].object("file");
            if (!description)
                throw std::invalid_argument("\"file\" is missing");
            const DatabaseImage file = read_program(*description);
            baseline.isa = file.isas.front();
            image.file.format = file.format;
            image.file.path = file.name;
            image.file.digest = file.digest;
            image.file.identity = file.identity;
            image.file.base = image.file.preferred = file.base;
            image.file.size = file.size;
            image.file.is_program = images[at].flag("program");
            image.code = read_code(images[at].objects("code"));
            image.calls = read_calls(images[at].objects("calls"), images.size());
            images[at].finish();
        }
        catch (const std::invalid_argument &error)
        {
            throw std::invalid_argument("image " + std::to_string(at) + ": " + error.what());
        }
    return baseline;
}
} // namespace chernobog::trace
