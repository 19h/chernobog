#include "common_places.hpp"
#include <algorithm>
#include <tuple>

namespace chernobog::trace
{
namespace
{
// Whether every difference is an address that was moved by `distance`.
bool is_moved(const rxt::List<uint8_t> &one, const rxt::List<uint8_t> &other, uint64_t distance)
{
    const size_t size = one.size();
    // The end of a moved address that has the byte, or zero.
    const auto find_end = [&](size_t byte) -> size_t
    {
        for (const size_t width : {size_t(8), size_t(4)})
            for (size_t begin = byte + 1 > width ? byte + 1 - width : 0;
                 begin <= byte && begin + width <= size; ++begin)
            {
                const uint64_t mask = width == 8 ? ~uint64_t(0) : 0xffffffff;
                const uint64_t moved = load_little(other.data() + begin, width) -
                                       load_little(one.data() + begin, width);
                if ((moved & mask) == (distance & mask))
                    return begin + width;
            }
        return 0;
    };
    for (size_t at = 0; at < size;)
        if (one.data()[at] == other.data()[at])
            ++at;
        else if (const size_t end = find_end(at))
            at = end;
        else
            return false;
    return true;
}

bool is_less(const rxt::List<uint8_t> &one, const rxt::List<uint8_t> &other)
{
    return std::lexicographical_compare(one.begin(), one.end(), other.begin(), other.end());
}
} // namespace

bool is_same_code(const rxt::Form &one, uint64_t base, const rxt::Form &other, uint64_t other_base)
{
    if (one.bytes.size() != other.bytes.size())
        return false;
    if (std::equal(one.bytes.begin(), one.bytes.end(), other.bytes.begin()))
        return true;
    return base != other_base && is_moved(one.bytes, other.bytes, other_base - base);
}

CommonPlaces::CommonPlaces(std::vector<ComparedRecording> recordings, bool by_name,
                           Progress *progress)
    : recordings_(std::move(recordings)), images_(recordings_, by_name, progress),
      depends_on_space_(recordings_.size()), lanes_(recordings_.size())
{
    for (size_t recording = 0; recording < recordings_.size(); ++recording)
    {
        const Store &store = this->store(recording);
        const History &history = store.history(progress);
        has_bytes_ &= store.recording().config().has(rxt::Capability::instruction_bytes);
        const Mapping *const mapping = recordings_[recording].mapping;
        depends_on_space_[recording] =
            !history.images().empty() || (mapping && mapping->is_usable());
        for (size_t lane = 0; lane < store.recording().lanes().size(); ++lane)
        {
            const rxt::Forms &forms = store.lane(lane).forms;
            lanes_[recording].emplace_back(forms.size());
            for (size_t form = 0; has_modes_ && form < forms.size(); ++form)
                has_modes_ = forms[form].mode != rxt::unknown_mode;
        }
        for (const LoadedImage &image : history.images())
        {
            std::vector<uint64_t> &changes = lanes_[recording][image.lane].changes;
            changes.push_back(image.begin);
            if (image.end)
                changes.push_back(*image.end);
        }
        for (Lane &lane : lanes_[recording])
        {
            std::sort(lane.changes.begin(), lane.changes.end());
            lane.changes.erase(std::unique(lane.changes.begin(), lane.changes.end()),
                               lane.changes.end());
        }
    }
}

CommonPlace CommonPlaces::get(uint32_t number) const
{
    const std::lock_guard lock(mutex_);
    return places_[number];
}

bool CommonPlace::operator<(const CommonPlace &other) const
{
    const auto key = [](const CommonPlace &place)
    { return std::tie(place.image, place.address, place.form->mode, place.recording); };
    if (key(*this) != key(other))
        return key(*this) < key(other);
    return is_less(form->bytes, other.form->bytes);
}

CommonAddress CommonPlaces::find(size_t recording, uint32_t lane, uint64_t instruction,
                                 const std::optional<uint32_t> &space, uint64_t address) const
{
    const Mapping *const mapping = recordings_[recording].mapping;
    if (mapping && mapping->choice().base)
        if (const auto found = mapping->find_address(lane, instruction, space, address))
            return {*images_.program(), *found - mapping->database().base};
    const History &history = store(recording).history();
    if (const auto image = history.find_image(lane, instruction, space, address))
        return {images_.find(recording, *image), address - history.images()[*image].module.base};
    return {CommonPlace::outside, address};
}

uint32_t CommonPlaces::add(const CommonPlace &place) const
{
    const auto is_same = [&](const CommonPlace &other)
    {
        return (!has_modes_ || place.form->mode == other.form->mode) &&
               (!has_bytes_ || is_same_code(*place.form, place.base, *other.form, other.base));
    };
    // The result does not depend on which thread was faster.
    const auto is_first = [&](const CommonPlace &other)
    {
        return place.recording != other.recording ? place.recording < other.recording
                                                  : is_less(place.form->bytes, other.form->bytes);
    };
    const std::lock_guard lock(mutex_);
    std::vector<uint32_t> &numbers = numbers_[{place.image, place.address}];
    for (const uint32_t number : numbers)
        if (is_same(places_[number]))
        {
            if (is_first(places_[number]))
                places_[number] = place;
            return number;
        }
    places_.push_back(place);
    numbers.push_back(uint32_t(places_.size() - 1));
    return numbers.back();
}

uint32_t CommonPlaces::number_of(size_t recording, uint32_t lane, uint32_t form,
                                 uint64_t instruction, const std::optional<uint32_t> &space) const
{
    CommonPlace place;
    place.form = &store(recording).lane(lane).forms[form];
    place.recording = uint32_t(recording);
    const CommonAddress address = find(recording, lane, instruction, space, place.form->address);
    place.image = address.image;
    place.address = address.address;
    place.base = place.form->address - place.address;
    std::atomic<uint32_t> &known = lanes_[recording][lane].known[form];
    if (const uint32_t last = known.load(std::memory_order_relaxed))
    {
        const CommonPlace other = get(last - 1);
        if (other.image == place.image && other.address == place.address)
            return last - 1;
    }
    const uint32_t number = add(place);
    known.store(number + 1, std::memory_order_relaxed);
    return number;
}

PlaceReader::PlaceReader(const CommonPlaces &places, size_t recording, size_t segment,
                         const Section &section)
    : places_(places), recording_(recording), segment_(places.store(recording).segments()[segment]),
      section_(section),
      first_(places.store(recording).recording().lanes()[segment_.lane].chunks[segment_.chunk].base)
{
    const std::vector<uint64_t> &changes = places.lanes_[recording][segment_.lane].changes;
    for (auto change = std::upper_bound(changes.begin(), changes.end(), first_);
         change != changes.end() && *change < first_ + segment_.instructions; ++change)
        ends_.push_back(uint32_t(*change - first_));
    if (places.depends_on_space_[recording])
    {
        stays_ = places.store(recording).history().stays(segment, section.chunk);
        for (const Stay &stay : stays_)
            ends_.push_back(stay.end);
    }
    ends_.push_back(segment_.instructions);
    std::sort(ends_.begin(), ends_.end());
    ends_.erase(std::unique(ends_.begin(), ends_.end()), ends_.end());
    numbers_.resize(section.chunk.forms().size());
}

bool PlaceReader::next()
{
    if (end_ == segment_.instructions)
        return false;
    begin_ = end_;
    end_ = ends_[part_++];
    while (stay_ < stays_.size() && stays_[stay_].end <= begin_)
        ++stay_;
    std::fill(numbers_.begin(), numbers_.end(), CommonPlaces::nowhere);
    return true;
}

void PlaceReader::number(uint32_t form)
{
    numbers_[form] = places_.number_of(recording_, segment_.lane, section_.chunk.forms()[form],
                                       first_ + begin_, space());
}

CommonAddress PlaceReader::look_at(uint64_t page, uint64_t address)
{
    const CommonAddress found =
        places_.find(recording_, segment_.lane, first_ + begin_, space(), address);
    const ComparedRecording &recording = places_.recordings()[recording_];
    // Somebody can have said that the program is only a part of an image.
    if (recording.mapping && recording.mapping->choice().base)
        return found;
    uint64_t first = page << rxt::page_bits, last = first | ((1 << rxt::page_bits) - 1);
    // Every border of an image counts, even if the instruction does not find it.
    const auto part_at = [&](uint64_t border)
    {
        if (border <= address)
            first = std::max(first, border);
        else
            last = std::min(last, border - 1);
    };
    for (const LoadedImage &image : places_.store(recording_).history().images())
        if (image.lane == segment_.lane && image.module.size)
        {
            part_at(image.module.base);
            if (image.module.base + image.module.size)
                part_at(image.module.base + image.module.size);
        }
    pages_[page % pages_.size()] = {part_, first, last, found.image, address - found.address};
    return found;
}

std::vector<uint32_t> read_places(const CommonPlaces &places, size_t recording, size_t segment,
                                  const Section &section)
{
    std::vector<uint32_t> numbers(section.path.size());
    PlaceReader reader(places, recording, segment, section);
    while (reader.next())
        for (uint32_t position = reader.begin(); position < reader.end(); ++position)
            numbers[position] = reader.place(section.path[position]);
    return numbers;
}
} // namespace chernobog::trace
