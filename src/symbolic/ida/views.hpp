#pragma once
#include "names.hpp"
#include "reader.hpp"
#include "symbolic/work/label_job.hpp"
#include "symbolic/work/view_job.hpp"
#include <functional>

// The views of functions that somebody has opened in the databases of this process. Only the main
// thread can use them.
namespace chernobog::symbolic
{
// One function. What needs the database happens in the calls, and everything else beside them.
class OpenView
{
  public:
    struct Options
    {
        ReadOptions read;
        ViewOptions view;
        std::chrono::milliseconds patience = ViewJob::Order().patience;
        // Gives inputs a value before the work begins. What it throws comes out of the
        // constructor.
        std::function<void(Code &)> fix;
    };
    // Reads the function, and nobody can do anything else meanwhile. Throws std::runtime_error
    // when that is not possible.
    OpenView(ea_t address, const Options &options);

    // Looks up names for about this long when the work needs some, and takes the newest view and
    // the newest labels. Whether there are more names to look up now.
    bool advance(std::chrono::milliseconds most);
    // Waits for the last view. Somebody can cancel the work in a box when it takes long.
    void finish();

    // Finds labels for the last view, as soon as it is there. They take the place of those that
    // are there already.
    void label(LabelJob::Work work);
    struct LabelState
    {
        // Of the last view, or null.
        const ViewLabels *labels = nullptr;
        // How many were taken.
        uint32_t version = 0;
        bool is_wanted = false, is_working = false;
        std::string problem;
    };
    LabelState labels() const;

    // Ends the work. What was taken stays.
    void cancel();
    // Ends everything. `has_ended` tells when it can be deleted without waiting.
    void close();
    bool has_ended() const { return job_->has_ended() && (!label_job_ || label_job_->has_ended()); }

    const Code &code() const { return *code_; }
    const ReadNotes &notes() const { return notes_; }
    ViewJob &job() { return *job_; }
    // How many views were taken.
    uint32_t version() const { return version_; }

    // How long it took to read the function, its prototype and frame, and names for all views.
    struct Times
    {
        std::chrono::microseconds code{0}, prototype{0}, names{0};
    };
    const Times &times() const { return times_; }

  private:
    // The names for one view. They do not depend on what the other one needs.
    struct Lookup
    {
        ViewJob::Request request;
        NameReader reader;
        size_t next = 0;
    };

    std::shared_ptr<const Code> code_;
    ReadNotes notes_;
    Times times_;
    uint32_t version_ = 0;
    // Has the prototype and the frame, which are the same for all views.
    std::optional<NameReader> reader_;
    std::optional<Lookup> lookup_;
    std::unique_ptr<ViewJob> job_;
    // Until there is a view for it.
    LabelJob::Work label_work_;
    std::unique_ptr<LabelJob> label_job_;
    uint32_t label_version_ = 0;
};

// A number for the view of a function in the current database. Throws std::runtime_error also
// when there are too many of them.
uint32_t open_view(ea_t address, const OpenView::Options &options);
// Throws std::invalid_argument when the current database has none with this number.
OpenView &find_view(uint64_t number);
void close_view(uint64_t number);
// Ends everything for a database, which is named by its number in IDA.
void close_views(int64_t database);
} // namespace chernobog::symbolic
