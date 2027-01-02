#pragma once
#include "symbolic/print/view.hpp"
#include "symbolic/recordings/results.hpp"
#include "thread.hpp"
#include <condition_variable>

namespace chernobog::symbolic
{
// What one recording says about a view.
struct ComparedRecording
{
    // For whoever has given it to the job.
    uint64_t number = 0;
    // Why nothing is known from it, or only which ways it shows.
    std::string problem;
    // Steps for which the view has no way.
    std::map<RecordedStep, Seen> refuted;
    // Nothing until calls were followed.
    std::optional<FunctionCheck> check;
};

// How each part of a view is known to be possible.
struct ViewLabels
{
    enum class Stage : uint8_t
    {
        // From the addresses in the recordings.
        counted,
        // Recorded calls were followed, too.
        followed,
        // Inputs were searched for what no recording shows. Before this, `Label::unknown` says
        // only that nobody has looked.
        searched
    };
    Stage stage = Stage::counted;
    Labels labels;
    // `Labelled::recording` is a place in it.
    std::vector<ComparedRecording> recordings;
};
const char *name_of(ViewLabels::Stage stage);
// Nothing for a line that execution does not come to, such as a bracket. For a condition, it is the
// label of what comes below it.
std::optional<Labelled> find_label(const Labels &labels, const Line &line);

// Finds labels for a view in a thread of its own. When other recordings come, it begins again.
//
// Only one thread may use it. None of the functions waits for the work, except for `wait` and the
// destructor.
class LabelJob
{
  public:
    using Publish = std::function<void(ViewLabels)>;
    // Calls `publish` whenever it knows more. It can use the terms of the view, whose deadline is
    // the same one. After that, it throws `OutOfTime`.
    using Work =
        std::function<void(const View &view, const Deadline &deadline, const Publish &publish)>;

    explicit LabelJob(std::unique_ptr<View> view);
    // Ends the work, and waits until it has ended.
    ~LabelJob();
    LabelJob(const LabelJob &) = delete;
    LabelJob &operator=(const LabelJob &) = delete;

    // Ends what goes on. Its labels stay until there are others.
    void start(Work work);
    // Takes the newest labels. False when there are no others than before.
    bool take();
    // Those that were taken last, or null.
    const ViewLabels *shown() const { return shown_.get(); }

    // Whether other labels can still come.
    bool is_working() const;
    // What went wrong in the last work.
    std::string problem() const;
    // Returns when there are labels to take, when the work ends, or after this time.
    void wait(std::chrono::milliseconds most) const;

    // Ends the work. The labels that are there stay.
    void cancel();
    // Ends everything. After this, only `has_ended` and the destructor may be called.
    void close();
    // Whether the destructor does not have to wait.
    bool has_ended() const;

  private:
    void run();

    // Only the thread of the work uses it, which also gives its memory back.
    std::unique_ptr<View> view_;
    // Only the thread of the owner uses it.
    std::unique_ptr<const ViewLabels> shown_;

    mutable std::mutex mutex_;
    mutable std::condition_variable changed_;
    // Everything from here on belongs to the mutex.
    Work next_work_;
    // Of the work that goes on, or of the next one.
    std::optional<Deadline> deadline_;
    std::unique_ptr<const ViewLabels> next_;
    std::string problem_;
    bool is_working_ = false, is_closed_ = false, has_ended_ = false;

    // The last one, because it uses all others.
    std::unique_ptr<Thread> thread_;
};
} // namespace chernobog::symbolic
