#include "session.hpp"
#include "comparison_request.hpp"
#include "note_request.hpp"
#include "overlay.hpp"
#include <algorithm>
#include <stdexcept>
#include <system_error>
#include <tuple>

namespace chernobog::trace
{
namespace fs = std::filesystem;

namespace
{
constexpr uint64_t no_end = ~uint64_t(0);

struct ReadTrace
{
    std::string key;
    OpenTrace trace;
    std::optional<FileState> file;
};

// Uses the cache where it helps. A cache that cannot be used costs only time.
ReadTrace read_trace(fs::path &path, const LoadJob::Order &order,
                     std::vector<std::string> &warnings, Progress *progress)
{
    std::unique_ptr<Cache> cache;
    const auto without_cache = [&](const std::exception &reason)
    {
        warnings.push_back(std::string("the cache was not used: ") + reason.what());
        cache.reset();
    };
    if (order.cache)
        try
        {
            cache = Cache::create(*order.cache);
        }
        catch (const StorageError &error)
        {
            without_cache(error);
        }
        catch (const std::system_error &error)
        {
            without_cache(error);
        }

    ReadTrace result;
    result.file = FileState::find(path);
    if (!result.file && cache && !order.key.empty())
        if (const std::optional<fs::path> other = cache->find_file(order.key))
        {
            warnings.push_back("the file is not at its place any more; this is the same recording "
                               "from another one");
            path = *other;
            result.file = FileState::find(path);
        }
    if (!result.file && cache)
    {
        if (const std::optional<std::string> key = cache->last_key(path))
        {
            result.trace = cache->open_trace(path, progress);
            result.key = *key;
            return result;
        }
    }
    if (cache)
        try
        {
            Cache::Added added = cache->add(path, progress);
            result.key = std::move(added.key);
            result.trace = std::move(added.trace);
            return result;
        }
        catch (const StorageError &error)
        {
            without_cache(error);
        }
        catch (const std::system_error &error)
        {
            // When it is the recording that cannot be read, that fails again.
            without_cache(error);
        }
    const std::shared_ptr<const MappedFile> file = MappedFile::open(path);
    result.trace = open_trace(file, progress);
    result.key = result.trace.report.format == SourceFormat::rxt ? key_of(*result.trace.store)
                                                                 : key_of(file->bytes(), progress);
    return result;
}

LoadJob::Result load(const LoadJob::Order &order, Progress *progress)
{
    LoadJob::Result result;
    result.path = order.path;
    ReadTrace read;
    if (order.known)
        read = {order.known->key, order.known->trace, order.known->file};
    else
    {
        read = read_trace(result.path, order, result.warnings, progress);
        if (!read.trace.warning.empty())
            result.warnings.push_back(read.trace.warning);
        if (!read.trace.summary)
            read.trace.summary = summarize(*read.trace.store, progress);
        result.is_other = !order.key.empty() && order.key != read.key;
    }
    if (result.is_other)
        result.warnings.push_back("the file is not the recording that was attached before");

    const Store &store = *read.trace.store;
    std::optional<Mapping> mapping;
    try
    {
        mapping.emplace(store, order.program, result.is_other ? MappingChoice() : order.choice,
                        progress);
    }
    catch (const std::invalid_argument &error)
    {
        // A choice that does not fit must not make the recording unusable.
        result.warnings.push_back(std::string("the choice of the program was dropped: ") +
                                  error.what());
        mapping.emplace(store, order.program, MappingChoice(), progress);
    }
    result.loaded = std::make_shared<const LoadedRecording>(LoadedRecording{
        std::move(read.key), std::move(read.trace), std::move(read.file), std::move(*mapping)});
    return result;
}

LoadJob::Result run(const LoadJob::Order &order, Progress *progress)
{
    LoadJob::Result failure;
    failure.path = order.path;
    try
    {
        return load(order, progress);
    }
    catch (const Cancelled &)
    {
        failure.is_cancelled = true;
    }
    catch (const std::system_error &error)
    {
        failure.error = "the file cannot be read: " + error.code().message();
    }
    catch (const std::exception &error)
    {
        failure.error = error.what();
    }
    return failure;
}

Value list_numbers(const std::vector<uint32_t> &numbers)
{
    Value list = Value::list();
    for (const uint32_t number : numbers)
        list.push(Value::number(number));
    return list;
}
} // namespace

void Scope::apply(Filter &filter) const
{
    if (!filter.window)
        filter.window = window;
    // A context is only a number within its lane.
    if (!filter.lane && !filter.context)
    {
        filter.lane = lane;
        filter.context = context;
    }
    if (!filter.begin && filter.end == no_end)
    {
        filter.begin = begin;
        filter.end = end;
    }
}

Value describe_choice(const MappingChoice &choice)
{
    Value value = Value::object();
    if (!choice.images.empty())
        value.set("modules", list_numbers(choice.images));
    if (choice.base)
        value.set("base", Value::address(*choice.base));
    if (!choice.spaces.empty())
        value.set("spaces", list_numbers(choice.spaces));
    if (choice.wants_all)
        value.set("all_spaces", Value::boolean(true));
    return value;
}

Value describe_scope(const Scope &scope)
{
    Value value = Value::object();
    if (scope.window)
        value.set("window", Value::number(*scope.window));
    if (scope.lane)
        value.set("lane", Value::number(*scope.lane));
    if (scope.context)
        value.set("context", Value::number(*scope.context));
    if (scope.begin || scope.end != no_end)
        value.set("events", Value::text(std::to_string(scope.begin) + ':' +
                                        (scope.end == no_end ? "" : std::to_string(scope.end))));
    return value;
}

MappingChoice read_choice(Options &options)
{
    MappingChoice choice;
    choice.images = options.positions("modules");
    choice.base = options.number("base");
    choice.spaces = options.positions("spaces");
    choice.wants_all = options.flag("all_spaces");
    return choice;
}

Scope read_scope(Options &options, const std::string &prefix)
{
    Scope scope;
    scope.window = options.number(prefix + "window");
    scope.context = options.number(prefix + "context");
    if (const std::optional<uint64_t> lane = options.number(prefix + "lane"))
    {
        if (*lane > 0xffffffff)
            throw std::invalid_argument("there is no such lane");
        scope.lane = uint32_t(*lane);
    }
    if (const auto events = options.events(prefix + "events"))
        std::tie(scope.begin, scope.end) = *events;
    return scope;
}

std::shared_ptr<const LoadedRecording> map_again(const LoadedRecording &recording,
                                                 DatabaseImage program, MappingChoice choice,
                                                 Progress *progress)
{
    return std::make_shared<const LoadedRecording>(LoadedRecording{
        recording.key, recording.trace, recording.file,
        Mapping(recording.store(), std::move(program), std::move(choice), progress)});
}

LoadJob::LoadJob(Order order)
    : result_(std::async(std::launch::async,
                         [this, order = std::move(order)] { return run(order, &progress_); }))
{
}

LoadJob::~LoadJob()
{
    cancel();
    result_.wait();
}

std::string Attachment::title() const
{
    return labels.name.empty() ? path.stem().u8string() : labels.name;
}

const char *name_of(Attachment::State state)
{
    constexpr const char *names[] = {"loading", "ready", "failed", "cancelled"};
    return names[size_t(state)];
}

Session::Session(std::string database, DatabaseImage program, Places places)
    : database_(std::move(database)), program_(std::move(program)), places_(std::move(places)),
      overlay_(std::make_unique<Overlay>()), notes_(std::make_unique<NoteSettings>()),
      comparisons_(std::make_unique<Comparisons>())
{
    if (places_.workspace)
        workspace_.emplace(*places_.workspace);
    restore();
}

Session::~Session()
{
    // All of them stop at the same time.
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        if (attachment->job)
            attachment->job->cancel();
}

void Session::restore()
{
    if (!workspace_ || database_.empty())
        return;
    std::vector<Workspace::Attachment> known;
    try
    {
        known = workspace_->attachments(database_);
    }
    catch (const StorageError &error)
    {
        // To store something now could replace what cannot be read.
        problem_ = error.what();
        workspace_.reset();
        return;
    }
    for (const Workspace::Attachment &entry : known)
    {
        Attachment &attachment = add(fs::u8path(entry.path));
        attachment.key = entry.key;
        try
        {
            Options choice(entry.choice), scope(entry.scope);
            attachment.choice = read_choice(choice);
            attachment.scope = read_scope(scope);
        }
        catch (const std::invalid_argument &error)
        {
            attachment.warnings.push_back(std::string("the stored choices cannot be read: ") +
                                          error.what());
        }
        if (entry.is_active)
            active_ = attachment.number;
        start(attachment);
    }
}

void Session::save()
{
    if (!workspace_ || database_.empty())
        return;
    std::vector<Workspace::Attachment> entries;
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        if (!attachment->is_temporary)
            entries.push_back({attachment->path.u8string(), attachment->key,
                               attachment->number == active_,
                               describe_choice(attachment->choice).json(),
                               describe_scope(attachment->scope).json()});
    try
    {
        workspace_->set_attachments(database_, entries);
        problem_.clear();
    }
    catch (const StorageError &error)
    {
        problem_ = error.what();
    }
}

const Attachment *Session::find(uint32_t number) const
{
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        if (attachment->number == number)
            return attachment.get();
    return nullptr;
}

Attachment &Session::get(uint32_t number)
{
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        if (attachment->number == number)
            return *attachment;
    throw std::invalid_argument("there is no such recording");
}

Attachment &Session::add(const fs::path &path)
{
    attachments_.push_back(std::make_unique<Attachment>());
    Attachment &attachment = *attachments_.back();
    attachment.number = ++last_number_;
    attachment.path = path;
    return attachment;
}

void Session::start(Attachment &attachment, std::shared_ptr<const LoadedRecording> known)
{
    ++selection_;
    if (attachment.job)
        abandon(std::move(attachment.job));
    attachment.state = Attachment::State::loading;
    attachment.error.clear();
    attachment.loaded.reset();
    attachment.file = Cache::SourceState::present;
    attachment.job =
        std::make_shared<LoadJob>(LoadJob::Order{attachment.path, attachment.key, places_.cache,
                                                 program_, attachment.choice, std::move(known)});
}

void Session::abandon(std::shared_ptr<LoadJob> job)
{
    job->cancel();
    abandoned_.push_back(std::move(job));
}

void Session::set_database(const std::string &database)
{
    if (database == database_)
        return;
    database_ = database;
    save();
}

void Session::set_program(DatabaseImage program)
{
    if (program == program_)
        return;
    program_ = std::move(program);
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        // A job that still runs is checked when it is done.
        if (attachment->loaded)
            start(*attachment, attachment->loaded);
}

void Session::update()
{
    abandoned_.erase(std::remove_if(abandoned_.begin(), abandoned_.end(),
                                    [](const std::shared_ptr<LoadJob> &job)
                                    { return job->wait(std::chrono::milliseconds(0)); }),
                     abandoned_.end());
    // The result of one can remove another one.
    std::vector<uint32_t> finished;
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        if (attachment->job && attachment->job->wait(std::chrono::milliseconds(0)))
            finished.push_back(attachment->number);
    for (const uint32_t number : finished)
        if (find(number))
            collect(get(number));
    if (!finished.empty())
        save();
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        if (attachment->loaded)
            check_file(*attachment);
}

void Session::collect(Attachment &attachment)
{
    ++selection_;
    const std::shared_ptr<LoadJob> job = std::move(attachment.job);
    attachment.job.reset();
    const LoadJob::Result &result = job->result();
    if (!result.loaded)
    {
        attachment.state =
            result.is_cancelled ? Attachment::State::cancelled : Attachment::State::failed;
        attachment.error = result.error;
        return;
    }
    const Mapping &mapping = result.loaded->mapping;
    if (result.is_other)
    {
        attachment.scope = {};
        attachment.bookmarks.clear();
    }
    attachment.warnings.insert(attachment.warnings.end(), result.warnings.begin(),
                               result.warnings.end());
    attachment.path = result.path;
    attachment.key = result.loaded->key;
    attachment.choice = mapping.choice();
    if (is_twin(attachment))
        return;
    if (workspace_ && !attachment.is_temporary)
        try
        {
            attachment.labels = workspace_->labels(attachment.key);
        }
        catch (const StorageError &error)
        {
            attachment.warnings.push_back(error.what());
        }
    if (attachment.choice == mapping.choice() && mapping.database() == program_)
    {
        attachment.loaded = result.loaded;
        attachment.state = Attachment::State::ready;
    }
    else
        start(attachment, result.loaded);
}

bool Session::is_twin(Attachment &attachment)
{
    const auto found = std::find_if(attachments_.begin(), attachments_.end(),
                                    [&](const std::unique_ptr<Attachment> &other)
                                    {
                                        // A later one that still loads will find this one.
                                        return other->key == attachment.key &&
                                               other.get() != &attachment &&
                                               !(other->job && other->number > attachment.number);
                                    });
    if (found == attachments_.end())
        return false;
    Attachment &other = **found;
    if (other.loaded || other.job)
    {
        attachment.state = Attachment::State::failed;
        attachment.error =
            "this recording is attached already, as number " + std::to_string(other.number);
        // It must not take over anything when that one is gone.
        attachment.key.clear();
        return true;
    }
    if (attachment.choice.is_automatic())
        attachment.choice = other.choice;
    if (attachment.scope.is_everything())
        attachment.scope = other.scope;
    attachment.is_temporary &= other.is_temporary;
    if (active_ == other.number)
        active_ = attachment.number;
    erase(other.number);
    return false;
}

void Session::set_file(Attachment &attachment, Cache::SourceState state)
{
    if (attachment.file != state)
        touch();
    attachment.file = state;
}

void Session::check_file(Attachment &attachment)
{
    const LoadedRecording &loaded = *attachment.loaded;
    const std::optional<FileState> now = FileState::find(attachment.path);
    if (!now)
    {
        // What was loaded stays usable.
        set_file(attachment, Cache::SourceState::missing);
        return;
    }
    if (!loaded.file || *now == *loaded.file)
    {
        if (attachment.file == Cache::SourceState::missing && loaded.file)
            set_file(attachment, Cache::SourceState::present);
        return;
    }
    if (attachment.file == Cache::SourceState::changed)
        return;
    set_file(attachment, Cache::SourceState::changed);
    LoadedRecording stale = loaded;
    stale.mapping.set_stale();
    attachment.loaded = std::make_shared<const LoadedRecording>(std::move(stale));
    ++selection_;
}

uint32_t Session::attach(const fs::path &path, bool is_temporary)
{
    ++selection_;
    const fs::path full = fs::u8path(full_name(path));
    for (const std::unique_ptr<Attachment> &attachment : attachments_)
        if (attachment->path == full)
        {
            // To attach it for good is more than to look at it.
            attachment->is_temporary &= is_temporary;
            const bool is_current =
                attachment->job || (attachment->loaded && attachment->loaded->file &&
                                    FileState::find(full) == attachment->loaded->file);
            const uint32_t number = attachment->number;
            if (!is_current)
                reload(number);
            else
                save();
            return number;
        }
    Attachment &attachment = add(full);
    attachment.is_temporary = is_temporary;
    if (!find(active_))
        active_ = attachment.number;
    start(attachment);
    save();
    return attachment.number;
}

void Session::reload(uint32_t number)
{
    Attachment &attachment = get(number);
    attachment.warnings.clear();
    start(attachment);
    save();
}

bool Session::cancel(uint32_t number)
{
    Attachment &attachment = get(number);
    if (!attachment.job)
        return false;
    abandon(std::move(attachment.job));
    attachment.job.reset();
    attachment.state = Attachment::State::cancelled;
    ++selection_;
    return true;
}

void Session::activate(uint32_t number)
{
    active_ = get(number).number;
    ++selection_;
    save();
}

void Session::detach(uint32_t number)
{
    Attachment &attachment = get(number);
    if (attachment.job)
        abandon(std::move(attachment.job));
    erase(number);
    if (active_ == number)
        active_ = attachments_.empty() ? 0 : attachments_.front()->number;
    save();
}

void Session::erase(uint32_t number)
{
    ++selection_;
    attachments_.erase(std::remove_if(attachments_.begin(), attachments_.end(),
                                      [&](const std::unique_ptr<Attachment> &attachment)
                                      { return attachment->number == number; }),
                       attachments_.end());
}

void Session::set_scope(uint32_t number, const Scope &scope)
{
    get(number).scope = scope;
    ++selection_;
    save();
}

void Session::set_labels(uint32_t number, const Workspace::Labels &labels)
{
    Attachment &attachment = get(number);
    if (attachment.key.empty())
        throw std::invalid_argument("the recording has to be loaded first");
    if (workspace_ && !attachment.is_temporary)
        workspace_->set_labels(attachment.key, labels);
    attachment.labels = labels;
    touch();
}

// Another process can have changed them, so that they are always read again.
Workspace::Bookmarks Session::bookmarks(uint32_t number)
{
    const Attachment &attachment = get(number);
    return workspace_ && !attachment.is_temporary ? workspace_->bookmarks(attachment.key)
                                                  : attachment.bookmarks;
}

void Session::change_bookmarks(uint32_t number,
                               const std::function<void(Workspace::Bookmarks &)> &change)
{
    Attachment &attachment = get(number);
    if (attachment.key.empty())
        throw std::invalid_argument("the recording has to be loaded first");
    if (workspace_ && !attachment.is_temporary)
        workspace_->change_bookmarks(attachment.key, change);
    else
    {
        Workspace::Bookmarks changed = attachment.bookmarks;
        change(changed);
        attachment.bookmarks = std::move(changed);
    }
    touch();
}

bool Session::set_mapping(uint32_t number, std::shared_ptr<const LoadedRecording> mapped)
{
    Attachment &attachment = get(number);
    if (!attachment.loaded || attachment.loaded->trace.store != mapped->trace.store ||
        attachment.file == Cache::SourceState::changed || !(mapped->mapping.database() == program_))
        return false;
    attachment.choice = mapped->mapping.choice();
    attachment.loaded = std::move(mapped);
    ++selection_;
    save();
    return true;
}
} // namespace chernobog::trace
