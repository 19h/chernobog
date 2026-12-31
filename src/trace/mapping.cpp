#include "mapping.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::trace
{
const char *name_of(Match match)
{
    constexpr const char *names[] = {nullptr, "name", "identity", "digest"};
    return names[size_t(match)];
}

std::string file_name(const std::string &path)
{
    const size_t slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

namespace
{
// The names of files on Windows do not distinguish these letters.
std::string lower(std::string text)
{
    for (char &character : text)
        if (character >= 'A' && character <= 'Z')
            character = char(character - 'A' + 'a');
    return text;
}

bool has(const std::vector<uint32_t> &numbers, uint32_t number)
{
    return std::find(numbers.begin(), numbers.end(), number) != numbers.end();
}

} // namespace

bool is_shared_half(rxt::Isa isa, uint64_t address)
{
    switch (isa)
    {
    case rxt::Isa::x86_64:
    case rxt::Isa::aarch64:
    case rxt::Isa::riscv64:
        return address >> 63;
    default:
        return address >> 31;
    }
}

Match match_image(const rxt::Module &module, const DatabaseImage &database)
{
    if (module.format != rxt::ImageFormat::unknown &&
        database.format != rxt::ImageFormat::unknown && module.format != database.format)
        return Match::none;
    if (module.digest && database.digest && *module.digest == *database.digest)
        return Match::digest;
    if (!module.identity.empty() && module.identity == database.identity)
        return Match::identity;
    const std::string name = file_name(module.path);
    const bool is_same = module.format == rxt::ImageFormat::pe ? lower(name) == lower(database.name)
                                                               : name == database.name;
    return !name.empty() && is_same ? Match::name : Match::none;
}

CodeMatch compare_code(const rxt::List<uint8_t> &recorded, const std::vector<uint8_t> &database,
                       const std::vector<bool> &is_fixed)
{
    // One byte is enough to see a difference.
    const bool is_whole = !recorded.empty() && database.size() >= recorded.size();
    CodeMatch match = is_whole ? CodeMatch::same : CodeMatch::unknown;
    for (size_t at = 0; at < std::min<size_t>(recorded.size(), database.size()); ++at)
        if (recorded[at] != database[at])
        {
            if (at >= is_fixed.size() || !is_fixed[at])
                return CodeMatch::different;
            if (is_whole)
                match = CodeMatch::relocated;
        }
    return match;
}

Mapping::Mapping(const Store &store, DatabaseImage database, MappingChoice choice,
                 Progress *progress)
    : store_(store), history_(store.history(progress)), database_(std::move(database)),
      choice_(std::move(choice))
{
    check_choice();
    const std::vector<rxt::Isa> &isas = database_.isas;
    const rxt::Isa isa = store_.recording().config().architecture.isa;
    if (std::find(isas.begin(), isas.end(), isa) == isas.end() || !database_.size)
        return;
    find_images();
    if (!choice_.is_manual() && match_ < Match::identity)
        return;
    find_candidates(progress);
    select();
}

void Mapping::check_choice() const
{
    if (choice_.base && !choice_.images.empty())
        throw std::invalid_argument("either modules or an address can be the program");
    for (const uint32_t image : choice_.images)
        if (image >= history_.images().size())
            throw std::invalid_argument("there is no such module");
    for (const uint32_t space : choice_.spaces)
        if (space >= history_.spaces().size())
            throw std::invalid_argument("there is no such address space");
}

void Mapping::find_images()
{
    if (choice_.base)
        return;
    if (!choice_.images.empty())
    {
        images_ = choice_.images;
        std::sort(images_.begin(), images_.end());
        images_.erase(std::unique(images_.begin(), images_.end()), images_.end());
        match_ = Match::digest;
        for (const uint32_t image : images_)
            match_ = std::min(match_, match_image(history_.images()[image].module, database_));
        return;
    }
    for (size_t number = 0; number < history_.images().size(); ++number)
    {
        const Match match = match_image(history_.images()[number].module, database_);
        if (match == Match::none || match < match_)
            continue;
        if (match > match_)
            images_.clear();
        match_ = match;
        images_.push_back(uint32_t(number));
    }
}

Filter Mapping::whole(const std::vector<uint32_t> &images) const
{
    Filter filter;
    filter.images = images;
    if (choice_.base)
        filter.addresses = {
            {*choice_.base, *choice_.base + std::min(database_.size - 1, ~*choice_.base)}};
    return filter;
}

void Mapping::find_candidates(Progress *progress)
{
    // Images of processes belong to an address space already.
    std::vector<uint32_t> others;
    for (const uint32_t number : images_)
    {
        const LoadedImage &image = history_.images()[number];
        if (!image.space)
        {
            others.push_back(number);
            continue;
        }
        Filter filter;
        filter.images = {number};
        const uint64_t instructions = Query(store_, filter, progress).count(progress);
        const auto known =
            std::find_if(candidates_.begin(), candidates_.end(), [&](const Candidate &candidate)
                         { return candidate.space == image.space; });
        if (known == candidates_.end())
            candidates_.push_back({image.space, {number}, instructions});
        else
        {
            known->images.push_back(number);
            known->instructions += instructions;
        }
    }
    if (choice_.base || !others.empty())
        add_spaces(others, progress);
    // Where nothing of it ran does not matter, unless that is so everywhere.
    const auto is_idle = [](const Candidate &candidate) { return !candidate.instructions; };
    if (!std::all_of(candidates_.begin(), candidates_.end(), is_idle))
        candidates_.erase(std::remove_if(candidates_.begin(), candidates_.end(), is_idle),
                          candidates_.end());
    std::sort(candidates_.begin(), candidates_.end(),
              [](const Candidate &first, const Candidate &second)
              { return first.space < second.space; });
}

// Finds the address spaces for something of which only the address is known.
void Mapping::add_spaces(const std::vector<uint32_t> &images, Progress *progress)
{
    const rxt::Isa isa = store_.recording().config().architecture.isa;
    const Query query(store_, whole(images), progress);
    const auto is_shared = [&](uint32_t image)
    { return is_shared_half(isa, history_.images()[image].module.base); };
    // A process has the upper half for itself.
    const bool is_machine = std::none_of(history_.spaces().begin(), history_.spaces().end(),
                                         [](const AddressSpace &space) { return space.process(); });
    const bool is_everywhere =
        is_machine && (choice_.base ? is_shared_half(isa, *choice_.base)
                                    : std::all_of(images.begin(), images.end(), is_shared));
    const uint64_t instructions = query.count(progress);
    if (history_.spaces().empty() || is_everywhere || !instructions)
    {
        candidates_.push_back({std::nullopt, images, instructions});
        return;
    }
    depends_on_space_ = true;
    const std::vector<uint64_t> counts = query.count_by_space(progress);
    for (size_t space = 0; space < counts.size(); ++space)
        if (counts[space])
            candidates_.push_back({space < history_.spaces().size()
                                       ? std::optional<uint32_t>(uint32_t(space))
                                       : std::nullopt,
                                   images, counts[space]});
}

void Mapping::select()
{
    for (const uint32_t space : choice_.spaces)
        if (std::none_of(candidates_.begin(), candidates_.end(),
                         [&](const Candidate &candidate) { return candidate.space == space; }))
            throw std::invalid_argument("the program did not run in address space " +
                                        std::to_string(space));
    for (size_t at = 0; at < candidates_.size(); ++at)
    {
        const std::optional<uint32_t> &space = candidates_[at].space;
        if (choice_.wants_all || candidates_.size() == 1 || (space && has(choice_.spaces, *space)))
            selected_.push_back(at);
    }
    if (candidates_.size() > 1 && selected_.empty())
    {
        state_ = MappingState::ambiguous;
        return;
    }
    for (const size_t at : selected_)
        selected_images_.insert(selected_images_.end(), candidates_[at].images.begin(),
                                candidates_[at].images.end());
    std::sort(selected_images_.begin(), selected_images_.end());
    selected_images_.erase(std::unique(selected_images_.begin(), selected_images_.end()),
                           selected_images_.end());
    // Without a wanted space there is nothing to exclude.
    depends_on_space_ &= selected_.size() < candidates_.size();
    state_ = choice_.is_manual() && match_ < Match::identity ? MappingState::manual
                                                             : MappingState::verified;
}

std::string Mapping::problem() const
{
    switch (state_)
    {
    case MappingState::ambiguous:
        return "the program ran in " + std::to_string(candidates_.size()) +
               " address spaces; choose one of them, or all";
    case MappingState::stale:
        return "the recording was changed after it was attached";
    case MappingState::unmapped:
        break;
    default:
        return "";
    }
    const std::vector<rxt::Isa> &isas = database_.isas;
    if (std::find(isas.begin(), isas.end(), store_.recording().config().architecture.isa) ==
        isas.end())
        return "the recording is of another processor";
    if (!database_.size)
        return "the database is empty";
    if (match_ == Match::name)
    {
        const bool is_other =
            database_.digest && std::all_of(images_.begin(), images_.end(), [&](uint32_t image)
                                            { return history_.images()[image].module.digest; });
        return std::string("the recording has a module with the same name, but ") +
               (is_other ? "it is another file" : "nothing shows that it is the same file");
    }
    if (history_.images().empty())
        return "the recording does not tell where the program was; choose an address";
    return "no module of the recording is the program of the database";
}

bool Mapping::is_selected_space(const std::optional<uint32_t> &space) const
{
    return std::any_of(selected_.begin(), selected_.end(),
                       [&](size_t at) { return candidates_[at].space == space; });
}

std::optional<Filter> Mapping::filter() const
{
    if (!is_usable() || (selected_images_.empty() && !choice_.base))
        return std::nullopt;
    Filter filter = whole(selected_images_);
    if (depends_on_space_)
        for (const size_t at : selected_)
            if (candidates_[at].space)
                filter.spaces.push_back(*candidates_[at].space);
    return filter;
}

std::optional<Filter> Mapping::filter(uint64_t first, uint64_t last) const
{
    if (!database_.size || first > last || last < database_.base ||
        first - std::min(first, database_.base) >= database_.size)
        return std::nullopt;
    std::optional<Filter> filter = this->filter();
    if (!filter)
        return std::nullopt;
    AddressRange range{std::max(first, database_.base) - database_.base,
                       std::min(last - database_.base, database_.size - 1)};
    if (choice_.base)
    {
        range.first += *choice_.base;
        range.last += *choice_.base;
        if (range.last < range.first)
            range.last = ~uint64_t(0);
    }
    filter->addresses = {range};
    return filter;
}

std::optional<uint64_t> Mapping::find_address(uint32_t lane, uint64_t instruction,
                                              const std::optional<uint32_t> &space,
                                              uint64_t address) const
{
    if (!is_usable())
        return std::nullopt;
    if (depends_on_space_ && !is_selected_space(space))
        return std::nullopt;
    if (choice_.base)
    {
        const uint64_t offset = address - *choice_.base;
        return offset < database_.size ? std::optional<uint64_t>(database_.base + offset)
                                       : std::nullopt;
    }
    const std::optional<uint32_t> image = history_.find_image(lane, instruction, space, address);
    if (!image || !has(selected_images_, *image))
        return std::nullopt;
    return database_.base + (address - history_.images()[*image].module.base);
}

std::optional<uint64_t> Mapping::find_recorded(const Execution &execution, const Setting &setting,
                                               uint64_t address) const
{
    const uint64_t offset = address - database_.base;
    if (choice_.base)
    {
        const uint64_t recorded = *choice_.base + offset;
        return find_address(execution, setting, recorded) == address
                   ? std::optional<uint64_t>(recorded)
                   : std::nullopt;
    }
    for (const uint32_t number : selected_images_)
    {
        const LoadedImage &image = history_.images()[number];
        const uint64_t recorded = image.module.base + offset;
        // Another image can have replaced a part of this one.
        if (image.lane == execution.lane && image.is_loaded_at(execution.instruction) &&
            image.contains(recorded) && find_address(execution, setting, recorded) == address)
            return recorded;
    }
    return std::nullopt;
}
} // namespace chernobog::trace
