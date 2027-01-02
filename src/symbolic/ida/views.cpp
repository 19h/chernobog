#include "views.hpp"
#include "common/warn_off.h"
#include <ida.hpp>
#include <kernwin.hpp>
#include "common/warn_on.h"
#include <algorithm>
#include <map>
#include <utility>

namespace chernobog::symbolic
{
namespace
{
using Clock = std::chrono::steady_clock;

// A window needs one, and a script closes them again.
constexpr size_t most_views = 64;

struct Views
{
    uint32_t last = 0;
    std::map<uint32_t, std::unique_ptr<OpenView>> open;
    // Their threads still give back memory.
    std::vector<std::unique_ptr<OpenView>> closed;
};

std::map<int64_t, Views> &all_views()
{
    static std::map<int64_t, Views> all;
    return all;
}

Views &current_views()
{
    Views &views = all_views()[int64_t(get_dbctx_id())];
    views.closed.erase(std::remove_if(views.closed.begin(), views.closed.end(),
                                      [](const std::unique_ptr<OpenView> &view)
                                      { return view->has_ended(); }),
                       views.closed.end());
    return views;
}

// Takes the time from one call to the next.
class Watch
{
  public:
    std::chrono::microseconds take()
    {
        const Clock::time_point now = Clock::now(), last = last_;
        last_ = now;
        return std::chrono::duration_cast<std::chrono::microseconds>(now - last);
    }

  private:
    Clock::time_point last_ = Clock::now();
};

class WaitBox
{
  public:
    WaitBox() { show_wait_box("Describing the function"); }
    ~WaitBox() { hide_wait_box(); }
    WaitBox(const WaitBox &) = delete;
    WaitBox &operator=(const WaitBox &) = delete;
};
} // namespace

OpenView::OpenView(ea_t address, const Options &options)
{
    Watch watch;
    Code code = read_function(address, &notes_, options.read);
    if (options.fix)
        options.fix(code);
    code_ = std::make_shared<const Code>(std::move(code));
    times_.code = watch.take();
    reader_.emplace(ea_t(code_->start), *code_);
    ViewJob::Order order;
    order.code = code_;
    order.signature = reader_->read_signature();
    order.options = options.view;
    order.patience = options.patience;
    reader_->read_frame(notes_.frame_start);
    times_.prototype = watch.take();
    job_ = std::make_unique<ViewJob>(std::move(order));
}

bool OpenView::advance(std::chrono::milliseconds most)
{
    // Always as many at once, so that a slow computer gives the types the same numbers.
    constexpr size_t addresses_at_once = 64;
    Watch watch;
    const Clock::time_point end = Clock::now() + most;
    do
    {
        if (!lookup_)
        {
            std::optional<ViewJob::Request> request = job_->take_request();
            if (!request)
                break;
            lookup_.emplace(Lookup{std::move(*request), *reader_});
        }
        const std::vector<uint64_t> &addresses = lookup_->request.addresses;
        const size_t first = lookup_->next;
        const size_t count = std::min(addresses.size() - first, addresses_at_once);
        lookup_->next += count;
        lookup_->reader.read_items(
            {addresses.begin() + ptrdiff_t(first), addresses.begin() + ptrdiff_t(first + count)});
        if (lookup_->next == addresses.size())
        {
            job_->give_names(lookup_->request.number, std::move(lookup_->reader.names));
            lookup_.reset();
        }
    } while (Clock::now() < end);
    times_.names += watch.take();
    // First of all: when it has ended by now, the next one is the last view.
    const bool is_last = !job_->is_working();
    version_ += job_->take_view();
    if (label_work_ && is_last)
    {
        if (!label_job_)
            if (std::unique_ptr<View> view = job_->take_source())
                label_job_ = std::make_unique<LabelJob>(std::move(view));
        if (label_job_)
            label_job_->start(std::move(label_work_));
        // Also when there is no view at all.
        label_work_ = nullptr;
    }
    if (label_job_)
        label_version_ += label_job_->take();
    return lookup_.has_value();
}

void OpenView::label(LabelJob::Work work) { label_work_ = std::move(work); }

OpenView::LabelState OpenView::labels() const
{
    LabelState state;
    state.version = label_version_;
    state.is_wanted = label_work_ || label_job_;
    state.is_working = label_work_ || (label_job_ && label_job_->is_working());
    if (label_job_)
    {
        state.labels = label_job_->shown();
        state.problem = label_job_->problem();
    }
    return state;
}

void OpenView::cancel()
{
    job_->cancel();
    label_work_ = nullptr;
    if (label_job_)
        label_job_->cancel();
}

void OpenView::finish()
{
    constexpr std::chrono::milliseconds patience(300), pause(20);
    const Clock::time_point start = Clock::now();
    std::optional<WaitBox> box;
    while (job_->is_working())
    {
        if (!advance(pause))
            job_->wait(pause);
        if (!box && Clock::now() - start > patience)
            box.emplace();
        if (box && user_cancelled())
            job_->cancel();
    }
    advance(std::chrono::milliseconds(0));
}

void OpenView::close()
{
    lookup_.reset();
    job_->close();
    if (label_job_)
        label_job_->close();
}

uint32_t open_view(ea_t address, const OpenView::Options &options)
{
    Views &views = current_views();
    if (views.open.size() >= most_views)
        throw std::runtime_error("there are too many open views; close some of them");
    auto view = std::make_unique<OpenView>(address, options);
    const uint32_t number = ++views.last;
    views.open.emplace(number, std::move(view));
    return number;
}

OpenView &find_view(uint64_t number)
{
    Views &views = current_views();
    const auto found = views.open.find(uint32_t(number));
    if (number != uint32_t(number) || found == views.open.end())
        throw std::invalid_argument("there is no view " + std::to_string(number));
    return *found->second;
}

void close_view(uint64_t number)
{
    find_view(number).close();
    Views &views = current_views();
    const auto found = views.open.find(uint32_t(number));
    views.closed.push_back(std::move(found->second));
    views.open.erase(found);
}

void close_views(int64_t database)
{
    const auto found = all_views().find(database);
    if (found == all_views().end())
        return;
    // All of them at once, because the destructors wait.
    for (const auto &[number, view] : found->second.open)
        view->close();
    all_views().erase(found);
}
} // namespace chernobog::symbolic
