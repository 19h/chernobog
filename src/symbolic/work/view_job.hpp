#pragma once
#include "symbolic/print/assumed.hpp"
#include "symbolic/print/formulas.hpp"
#include "symbolic/print/variables.hpp"
#include "symbolic/print/view.hpp"
#include "thread.hpp"
#include <array>
#include <condition_variable>

namespace chernobog::symbolic
{
// Makes the text of a function in its own threads, while somebody does something else. When that
// takes long, a quick view comes first.
//
// Only one thread may use it, the one that can ask the database for names. None of the functions
// waits for the work, except for `wait` and the destructor.
class ViewJob
{
  public:
    struct Order
    {
        std::shared_ptr<const Code> code;
        // Its types are numbers in the names that come later.
        Signature signature;
        // Without the deadline in them, because `cancel` ends the work and nothing else.
        ViewOptions options;
        // A view that is not there by then gets a quick one in front of it.
        std::chrono::milliseconds patience{2000};
    };
    // Something to show. It does not change, and has nothing of the terms.
    struct Shown
    {
        View::Detail detail = View::Detail::complete;
        // With comments in front of it about the detail and the assumptions, and without the
        // terms of the variables.
        Text text;
        std::vector<Assumed> assumed;
        // By the names of the variables in the text.
        std::map<std::string, VariableNote> variables;
        // For solvers, without the terms of the symbols.
        Formulas formulas;
        std::vector<std::pair<const char *, size_t>> counts;
        // Since the job began.
        std::chrono::microseconds time{0};
    };
    // A view needs the names of these addresses, and waits for them.
    struct Request
    {
        uint32_t number = 0;
        std::vector<uint64_t> addresses;
    };

    explicit ViewJob(Order order);
    // Ends the work, and waits until it has ended.
    ~ViewJob();
    ViewJob(const ViewJob &) = delete;
    ViewJob &operator=(const ViewJob &) = delete;

    // Each request only once.
    std::optional<Request> take_request();
    // All other names of the function belong to them, too.
    void give_names(uint32_t request, Names names);

    // Takes the newest view. False when there is no other one than before.
    bool take_view();
    // The one that was taken last, or null. It stays until the next one is taken.
    const Shown *shown() const { return shown_.get(); }
    // What the last one was written from, for more work on it. Nothing before the work has ended
    // and the last view was taken, and only once.
    std::unique_ptr<View> take_source();

    // Whether another view can still come.
    bool is_working() const;
    bool is_cancelled() const { return deadlines_[full].is_cancelled(); }
    // Why there is no full view, when that was not the time. Empty in other cases.
    std::string problem() const;
    // Returns when there is a request or a view to take, when the work ends, or after this time.
    void wait(std::chrono::milliseconds most) const;

    // Ends the work. The view that was taken stays. Nothing happens when it has ended before.
    void cancel();
    // Ends everything. The memory of a large view takes some time, so its threads give it back.
    // After this, only `has_ended` and the destructor may be called.
    void close();
    // Whether the destructor does not have to wait.
    bool has_ended() const;

  private:
    enum Kind : uint8_t
    {
        full,
        quick,
        kind_count
    };
    // The work on one of them.
    struct Part
    {
        // Until the owner takes it.
        std::optional<Request> request;
        std::optional<Names> names;
        bool is_over = false;
        // What went wrong.
        std::string problem;
    };

    void run();
    bool wait_for_turn();
    void make(Kind kind);
    Names ask(Kind kind, std::vector<uint64_t> addresses);
    std::unique_ptr<Shown> write(View &view, const Names &names) const;
    bool has_news() const;

    const Order order_;
    const Deadline::Clock::time_point start_ = Deadline::Clock::now();
    const std::array<Deadline, kind_count> deadlines_ = {};
    // Only the thread of the owner uses it.
    std::unique_ptr<const Shown> shown_;

    mutable std::mutex mutex_;
    // Tells the work about the owner, and the owner about the work.
    mutable std::condition_variable changed_;
    // Everything from here on belongs to the mutex.
    std::array<Part, kind_count> parts_;
    // Until the owner takes it.
    std::unique_ptr<const Shown> next_;
    // Of the newest one.
    std::unique_ptr<View> source_;
    bool has_full_ = false;
    // To be deleted.
    std::vector<std::unique_ptr<const Shown>> old_;
    bool is_working_ = true, is_closed_ = false, has_ended_ = false;

    // The last one, because it uses all others.
    std::unique_ptr<Thread> thread_;
};
} // namespace chernobog::symbolic
