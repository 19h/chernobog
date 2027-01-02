#include "view_labels.hpp"
#include "labels.hpp"
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
class Labeller
{
  public:
    Labeller(const std::vector<trace::NumberedRecording> &recordings,
             const ViewLabelOptions &options, const View &view, const Deadline &deadline,
             const LabelJob::Publish &publish)
        : recordings_(recordings), options_(options), description_(view.description),
          results_(list_results(view.outline)), deadline_(deadline), publish_(publish),
          interrupt_(deadline, [this] { progress_.cancel(); })
    {
    }

    void run()
    {
        result_.recordings.resize(recordings_.size());
        ways_.resize(recordings_.size());
        for (size_t at = 0; at < recordings_.size(); ++at)
        {
            result_.recordings[at].number = recordings_[at].number;
            attempt(at, [&] { count(at); });
        }
        // Addresses do not tell with which values a function was called.
        const bool is_fixed = !description_.code->fixed.empty();
        if (!is_fixed)
            publish(ViewLabels::Stage::counted);
        for (size_t at = 0; at < recordings_.size(); ++at)
            if (ways_[at] || (is_fixed && result_.recordings[at].problem.empty()))
                attempt(at, [&] { follow(at); });
        publish(ViewLabels::Stage::followed);
        WitnessOptions search = options_.search;
        search.deadline = deadline_;
        find_inputs(result_.labels, description_, std::move(search));
        result_.stage = ViewLabels::Stage::searched;
        publish_(result_);
    }

  private:
    template <class Work> void attempt(size_t at, const Work &work)
    {
        try
        {
            deadline_.check();
            work();
        }
        catch (const trace::Cancelled &)
        {
            throw OutOfTime(true);
        }
        catch (const OutOfTime &)
        {
            throw;
        }
        catch (const std::exception &error)
        {
            result_.recordings[at].problem = error.what();
        }
    }

    void count(size_t at)
    {
        const trace::LoadedRecording &recording = *recordings_[at].recording;
        if (!recording.mapping.is_usable())
            throw std::runtime_error("nobody knows where the program is in the recording");
        if (!description_.code->fixed.empty())
            return;
        ways_[at] = count_ways(description_, recording.store(), recording.mapping, &progress_);
        result_.recordings[at].refuted = ways_[at]->refuted;
    }

    void follow(size_t at)
    {
        const trace::LoadedRecording &recording = *recordings_[at].recording;
        const RecordedCalls calls(recording.store(), recording.mapping, {description_.code.get()},
                                  &progress_);
        FunctionCheckOptions options = options_.check;
        options.ways = ways_[at] ? &*ways_[at] : nullptr;
        options.results = results_;
        options.deadline = deadline_;
        result_.recordings[at].check = check_function(description_, calls, 0, options);
    }

    void publish(ViewLabels::Stage stage)
    {
        std::vector<Evidence> evidence;
        for (size_t at = 0; at < recordings_.size(); ++at)
        {
            const std::optional<FunctionCheck> &check = result_.recordings[at].check;
            evidence.push_back({ways_[at] ? &*ways_[at] : nullptr, check ? &*check : nullptr});
        }
        result_.stage = stage;
        result_.labels = label_recorded(description_, evidence);
        publish_(result_);
    }

    const std::vector<trace::NumberedRecording> &recordings_;
    const ViewLabelOptions &options_;
    const Description &description_;
    // What the text shows.
    const std::vector<Place> results_;
    const Deadline &deadline_;
    const LabelJob::Publish &publish_;
    trace::Progress progress_;
    const Deadline::Interrupt interrupt_;
    std::vector<std::optional<RecordedWays>> ways_;
    ViewLabels result_;
};
} // namespace

LabelJob::Work label_view(std::vector<trace::NumberedRecording> recordings,
                          const ViewLabelOptions &options)
{
    return [recordings = std::move(recordings), options](const View &view, const Deadline &deadline,
                                                         const LabelJob::Publish &publish)
    { Labeller(recordings, options, view, deadline, publish).run(); };
}
} // namespace chernobog::symbolic
