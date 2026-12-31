#include "desk.hpp"
#include "annotator.hpp"
#include "database.hpp"
#include "painter.hpp"
#include "../../common/warn_off.h"
#include <pro.h>
#include <ida.hpp>
#include <kernwin.hpp>
#include "../../common/warn_on.h"
#include <future>
#include <map>
#include <memory>

namespace chernobog::trace::ida
{
namespace
{
using Clock = std::chrono::steady_clock;

struct Desk
{
    CurrentDatabase database;
    std::unique_ptr<Session> session;
    std::unique_ptr<Painter> painter;
    std::unique_ptr<Annotator> annotator;
};

std::map<int64_t, std::unique_ptr<Desk>> &desks()
{
    static std::map<int64_t, std::unique_ptr<Desk>> all;
    return all;
}

template <typename Find> std::optional<std::filesystem::path> find_place(Find find)
{
    try
    {
        return find();
    }
    catch (const StorageError &)
    {
        // Recordings can be used without it.
        return std::nullopt;
    }
}

Desk &current_desk(int64_t database)
{
    std::unique_ptr<Desk> &desk = desks()[database];
    if (!desk)
        desk = std::make_unique<Desk>();
    const DatabaseImage &program = desk->database.describe();
    const std::string path = CurrentDatabase::path();
    if (!desk->session)
    {
        desk->session = std::make_unique<Session>(
            path, program,
            Session::Places{find_place(Cache::default_root), find_place(Workspace::default_file)});
        desk->painter =
            std::make_unique<Painter>(database, desk->session->overlay(), desk->database);
        desk->annotator = std::make_unique<Annotator>(database, *desk->session, desk->database);
    }
    desk->session->set_program(program);
    desk->session->set_database(path);
    return *desk;
}

class WaitBox
{
  public:
    WaitBox() { show_wait_box("Reading the recording"); }
    ~WaitBox() { hide_wait_box(); }
    WaitBox(const WaitBox &) = delete;
    WaitBox &operator=(const WaitBox &) = delete;

    void show(const Progress &progress)
    {
        const uint64_t total = progress.total();
        if (!total || Clock::now() < next_)
            return;
        next_ = Clock::now() + std::chrono::milliseconds(200);
        const double part = double(std::min(progress.done(), total)) / double(total);
        replace_wait_box("Reading the recording: %d%%", int(part * 100));
    }

  private:
    Clock::time_point next_;
};

} // namespace

void run_beside(const std::function<void(Progress *)> &work,
                const std::optional<std::chrono::milliseconds> &most)
{
    constexpr std::chrono::milliseconds patience(300), pause(20);
    Progress progress;
    std::future<void> done = std::async(std::launch::async, [&] { work(&progress); });
    if (most && *most < patience && done.wait_for(*most) != std::future_status::ready)
        progress.cancel();
    if (done.wait_for(patience) != std::future_status::ready)
    {
        WaitBox box;
        while (done.wait_for(pause) != std::future_status::ready)
        {
            box.show(progress);
            if (user_cancelled())
                progress.cancel();
        }
    }
    done.get();
}

std::vector<NumberedRecording> find_recordings(bool waits, std::vector<std::string> &omitted)
{
    struct Entry
    {
        uint32_t number = 0;
        std::shared_ptr<const LoadedRecording> loaded;
        std::shared_ptr<LoadJob> job;
    };
    // Others can be attached and detached while somebody waits.
    std::vector<Entry> entries;
    Desk &desk = current_desk(int64_t(get_dbctx_id()));
    const DatabaseImage program = desk.database.describe();
    for (const std::unique_ptr<Attachment> &attachment : desk.session->attachments())
        entries.push_back({attachment->number, attachment->loaded, attachment->job});
    if (entries.empty())
        omitted.emplace_back("no recording is attached");
    std::vector<NumberedRecording> result;
    for (Entry &entry : entries)
    {
        // The session takes the result when it answers the next question. That is not for here,
        // because it could be in the middle of an answer.
        if (entry.job)
        {
            if (waits)
                run_beside(
                    [&](Progress *progress)
                    {
                        while (!entry.job->wait(std::chrono::milliseconds(10)))
                            Progress::check(progress);
                    });
            entry.loaded = entry.job->wait(std::chrono::milliseconds(0))
                               ? entry.job->result().loaded
                               : nullptr;
        }
        const std::string name = "recording " + std::to_string(entry.number);
        if (!entry.loaded)
            omitted.push_back(name + " is not loaded");
        else if (!entry.loaded->mapping.is_usable())
            omitted.push_back(name + ": " + entry.loaded->mapping.problem());
        // The program was moved while it was loaded.
        else if (!(entry.loaded->mapping.database() == program))
            omitted.push_back(name + " belongs to an earlier state of the program");
        else
            result.push_back({entry.number, std::move(entry.loaded)});
    }
    return result;
}

std::string ask(const Question &question)
{
    const int64_t database = int64_t(get_dbctx_id());
    if (!is_main_thread())
        return refuse("invalid", "only the main thread can ask");
    if (database < 0)
        return refuse("invalid", "no database is open");
    try
    {
        Desk &desk = current_desk(database);
        const std::string text =
            answer(*desk.session, desk.database, question,
                   [](const std::function<void(Progress *)> &work) { run_beside(work); });
        desk.painter->update();
        desk.annotator->update();
        return text;
    }
    catch (const std::exception &error)
    {
        return refuse("internal", error.what());
    }
}

void close(int64_t database) { desks().erase(database); }
} // namespace chernobog::trace::ida
