#include "place_counts.hpp"
#include "calls.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// Counts the instructions of one segment.
class SegmentCounter
{
  public:
    SegmentCounter(const CommonPlaces &places, const ComparedPart &part, size_t number)
        : store_(places.store(part.recording)), number_(number),
          segment_(store_.segments()[number]), section_(store_.section(number, false)),
          forms_(store_.lane(segment_.lane).forms),
          reader_(places, part.recording, number, *section_),
          can_follow_(store_.recording().config().has(rxt::Capability::transitions)),
          counts_(section_->chunk.forms().size())
    {
        for (const uint32_t form : section_->chunk.forms())
            is_condition_.push_back(forms_[form].flow == rxt::Flow::conditional_jump &&
                                    !forms_[form].bytes.empty());
        const std::vector<rxt::Event> &events = section_->chunk.events();
        if (events.empty())
            return;
        // Something can have happened between the instruction and the next one.
        is_disturbed_.resize(size_t(segment_.instructions) + 2);
        for (const rxt::Event &event : events)
        {
            is_disturbed_[event.position] = 1;
            if (event.position)
                is_disturbed_[event.position - 1] = 1;
        }
    }

    // `add` gets the numbers of each place, which can come several times.
    template <class Add> void run(const Query &query, bool wants_all, Add add)
    {
        std::vector<uint32_t> positions;
        if (!wants_all)
            positions = query.positions(number_, section_);
        size_t at = 0;
        while (reader_.next())
        {
            if (wants_all)
                for (uint32_t position = reader_.begin(); position < reader_.end(); ++position)
                    count(position);
            else
                for (; at < positions.size() && positions[at] < reader_.end(); ++at)
                    count(positions[at]);
            for (const uint32_t form : used_)
            {
                counts_[form].place = reader_.place(form);
                counts_[form].address = forms_[section_->chunk.forms()[form]].address;
                add(counts_[form]);
                counts_[form] = {};
            }
            used_.clear();
        }
    }

  private:
    void count(uint32_t position)
    {
        const uint32_t form = section_->path[position];
        PlaceCount &count = counts_[form];
        if (!count.executions++)
        {
            count.first = segment_.first + position;
            used_.push_back(form);
        }
        if (is_condition_[form] && can_follow_)
            follow(position, forms_[section_->chunk.forms()[form]], count);
    }

    void follow(uint32_t position, const rxt::Form &form, PlaceCount &count)
    {
        while (section_->spans[span_].end <= position)
            ++span_;
        const Span &span = section_->spans[span_];
        std::optional<uint64_t> next;
        if (position + 1 < span.end && span.context != rxt::unknown_context &&
            (is_disturbed_.empty() || !is_disturbed_[position]))
            next = forms_[section_->chunk.forms()[section_->path[position + 1]]].address;
        else if (const auto found =
                     find_continuation(store_, store_.execution(number_, *section_, position)))
            next = found->address;
        if (next)
            ++(*next == form.address + form.bytes.size() ? count.passed : count.taken);
    }

    const Store &store_;
    const size_t number_;
    const Store::Segment &segment_;
    const std::shared_ptr<const Section> section_;
    const rxt::Forms &forms_;
    PlaceReader reader_;
    const bool can_follow_;
    // By local form.
    std::vector<uint8_t> is_condition_;
    std::vector<PlaceCount> counts_;
    std::vector<uint32_t> used_;
    // By position. Empty when nothing happened in the chunk.
    std::vector<uint8_t> is_disturbed_;
    size_t span_ = 0;
};
} // namespace

std::vector<PlaceCount> count_places(const CommonPlaces &places, const ComparedPart &part,
                                     Progress *progress)
{
    const Store &store = places.store(part.recording);
    const Query query(store, part.filter, progress);
    const std::vector<size_t> segments = query.segments();
    const bool wants_all = part.filter == Filter();
    std::mutex mutex;
    // By place.
    std::vector<PlaceCount> counts;
    if (progress)
        progress->start(segments.size());
    for_each_parallel(segments.size(),
                      [&](size_t at)
                      {
                          Progress::step(progress, 1);
                          std::vector<PlaceCount> found;
                          SegmentCounter(places, part, segments[at])
                              .run(query, wants_all,
                                   [&](const PlaceCount &count) { found.push_back(count); });
                          const std::lock_guard lock(mutex);
                          for (const PlaceCount &count : found)
                          {
                              if (count.place >= counts.size())
                                  counts.resize(size_t(count.place) + 1);
                              PlaceCount &sum = counts[count.place];
                              sum.place = count.place;
                              if (!sum.executions || count.first < sum.first)
                              {
                                  sum.first = count.first;
                                  sum.address = count.address;
                              }
                              sum.executions += count.executions;
                              sum.taken += count.taken;
                              sum.passed += count.passed;
                          }
                      });
    counts.erase(std::remove_if(counts.begin(), counts.end(),
                                [](const PlaceCount &count) { return !count.executions; }),
                 counts.end());
    return counts;
}
} // namespace chernobog::trace
