#pragma once
#include "cache.hpp"
#include "file.hpp"
#include "mapping.hpp"
#include "options.hpp"
#include "workspace.hpp"
#include <chrono>
#include <future>

namespace chernobog::trace
{
class Comparisons;
struct NoteSettings;
struct Overlay;

// The part of a recording that the user looks at. Everything that is set must
// apply.
struct Scope
{
    std::optional<uint64_t> window, context;
    // Position in `rxt::Recording::lanes`.
    std::optional<uint32_t> lane;
    // Numbers of events. `end` is not included.
    uint64_t begin = 0, end = ~uint64_t(0);

    bool is_everything() const
    {
        return !window && !context && !lane && !begin && end == ~uint64_t(0);
    }
    // Completes a filter where it says nothing about these.
    void apply(Filter &filter) const;
};

// Options for choices and scopes. They are also what a workspace stores.
Value describe_choice(const MappingChoice &choice);
Value describe_scope(const Scope &scope);
MappingChoice read_choice(Options &options);
// All of its options begin with `prefix`.
Scope read_scope(Options &options, const std::string &prefix = {});

// A recording that can be used with a database. It does not change, so that
// every thread can use it.
struct LoadedRecording
{
    // As `key_of` makes it.
    std::string key;
    // Always has a summary.
    OpenTrace trace;
    // Missing when only the cache still has it.
    std::optional<FileState> file;
    Mapping mapping;

    const Store &store() const { return *trace.store; }
};
// The same recording with another choice or for another program. Throws
// std::invalid_argument when the choice does not fit, and Cancelled.
std::shared_ptr<const LoadedRecording> map_again(const LoadedRecording &recording,
                                                 DatabaseImage program, MappingChoice choice,
                                                 Progress *progress = nullptr);

// Reads a recording in its own thread, and maps it.
class LoadJob
{
  public:
    struct Order
    {
        std::filesystem::path path;
        // What it was before, or empty.
        std::string key;
        std::optional<std::filesystem::path> cache;
        DatabaseImage program;
        MappingChoice choice;
        // When only the mapping has to be made again.
        std::shared_ptr<const LoadedRecording> known;
    };
    struct Result
    {
        // Null after a failure and when it was cancelled.
        std::shared_ptr<const LoadedRecording> loaded;
        std::string error;
        bool is_cancelled = false;
        std::vector<std::string> warnings;
        // Where it was found.
        std::filesystem::path path;
        // Whether it is not what it was before, so that choices are void.
        bool is_other = false;
    };
    explicit LoadJob(Order order);
    ~LoadJob();
    LoadJob(const LoadJob &) = delete;
    LoadJob &operator=(const LoadJob &) = delete;

    void cancel() { progress_.cancel(); }
    const Progress &progress() const { return progress_; }
    // Every thread can wait.
    bool wait(std::chrono::milliseconds time) const
    {
        return result_.wait_for(time) == std::future_status::ready;
    }
    const Result &result() const { return result_.get(); }

  private:
    Progress progress_;
    std::shared_future<Result> result_;
};

// A recording that belongs to the work on a database.
struct Attachment
{
    enum class State : uint8_t
    {
        loading,
        ready,
        failed,
        cancelled
    };

    // Does not change, and no other attachment of the session gets it.
    uint32_t number = 0;
    std::filesystem::path path;
    // Whether it is forgotten with the session.
    bool is_temporary = false;
    State state = State::loading;
    // Empty until it is known.
    std::string key;
    Workspace::Labels labels;
    // Only of a recording that is forgotten with the session.
    Workspace::Bookmarks bookmarks;
    MappingChoice choice;
    Scope scope;
    // Why it failed.
    std::string error;
    std::vector<std::string> warnings;
    // Null unless it is ready.
    std::shared_ptr<const LoadedRecording> loaded;
    // The file compared with what was loaded.
    Cache::SourceState file = Cache::SourceState::present;
    // Null unless it is loading.
    std::shared_ptr<LoadJob> job;

    // The name for people.
    std::string title() const;
};
const char *name_of(Attachment::State state);

// The recordings of one database. Several sessions know nothing of each other.
// Everything happens in the thread that calls, except for jobs, of which
// `update` collects the results.
class Session
{
  public:
    struct Places
    {
        // Directory of the cache. Missing when none is wanted.
        std::optional<std::filesystem::path> cache;
        // File of the workspace. When it is missing, the session is forgotten.
        std::optional<std::filesystem::path> workspace;
    };
    // `database` names the file of the database, or is empty when it has none.
    // Starts to load what was attached to it before.
    Session(std::string database, DatabaseImage program, Places places);
    // Stops all jobs.
    ~Session();
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    // The database was saved as another file. What belongs to the old one stays
    // with it.
    void set_database(const std::string &database);
    // When the program was moved, everything is mapped again.
    void set_program(DatabaseImage program);
    const DatabaseImage &program() const { return program_; }
    const Places &places() const { return places_; }

    // Collects the results of jobs and looks whether files were changed.
    void update();

    const std::vector<std::unique_ptr<Attachment>> &attachments() const { return attachments_; }
    // Null when there is none.
    const Attachment *find(uint32_t number) const;
    const Attachment *active() const { return find(active_); }

    // Starts to load a recording. A file that is attached already is loaded
    // again when it needs that. The first recording becomes the active one.
    uint32_t attach(const std::filesystem::path &path, bool is_temporary);
    // Reads the file again. These throw std::invalid_argument when there is no
    // such attachment.
    void reload(uint32_t number);
    // Stops loading it. False when it is not loading.
    bool cancel(uint32_t number);
    void activate(uint32_t number);
    // The file stays where it is, and the cache keeps what it has.
    void detach(uint32_t number);
    void set_scope(uint32_t number, const Scope &scope);
    void set_labels(uint32_t number, const Workspace::Labels &labels);
    // The recording must have been loaded. `change` is as for the workspace.
    Workspace::Bookmarks bookmarks(uint32_t number);
    void change_bookmarks(uint32_t number,
                          const std::function<void(Workspace::Bookmarks &)> &change);
    // Takes the result of `map_again`. False when the recording was loaded
    // again or the program was moved meanwhile.
    bool set_mapping(uint32_t number, std::shared_ptr<const LoadedRecording> mapped);

    // Grows with every change here, except for the progress of jobs.
    uint64_t revision() const { return selection_ + touches_; }
    // The same for changes after which questions about executions can have other
    // answers.
    uint64_t selection() const { return selection_; }
    // Something else was changed that windows show.
    void touch() { ++touches_; }
    // Which coverage the windows of the database show.
    Overlay &overlay() { return *overlay_; }
    const Overlay &overlay() const { return *overlay_; }
    // Which notes the text of functions has.
    NoteSettings &notes() { return *notes_; }
    const NoteSettings &notes() const { return *notes_; }
    // The last ones that somebody has asked for. Other threads can use them, too.
    Comparisons &comparisons() const { return *comparisons_; }
    // Why the workspace does not keep this session, or empty.
    const std::string &problem() const { return problem_; }

  private:
    Attachment &get(uint32_t number);
    Attachment &add(const std::filesystem::path &path);
    void start(Attachment &attachment, std::shared_ptr<const LoadedRecording> known = nullptr);
    // Stops a job without waiting for its end.
    void abandon(std::shared_ptr<LoadJob> job);
    void collect(Attachment &attachment);
    // Whether the recording is attached twice. An attachment whose file was
    // missing then gives everything to the new one.
    bool is_twin(Attachment &attachment);
    void check_file(Attachment &attachment);
    void set_file(Attachment &attachment, Cache::SourceState state);
    void erase(uint32_t number);
    void restore();
    void save();

    std::string database_;
    DatabaseImage program_;
    const Places places_;
    std::optional<Workspace> workspace_;
    std::vector<std::unique_ptr<Attachment>> attachments_;
    std::vector<std::shared_ptr<LoadJob>> abandoned_;
    uint32_t active_ = 0, last_number_ = 0;
    uint64_t selection_ = 0, touches_ = 0;
    std::unique_ptr<Overlay> overlay_;
    std::unique_ptr<NoteSettings> notes_;
    std::unique_ptr<Comparisons> comparisons_;
    std::string problem_;
};
} // namespace chernobog::trace
