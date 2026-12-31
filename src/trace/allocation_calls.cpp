#include "allocation_calls.hpp"
#include "call_values.hpp"
#include "invocation_report.hpp"
#include "rxt/system.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <unordered_map>

namespace chernobog::trace
{
namespace
{
constexpr uint64_t unknown = AllocatorCall::unknown;
// Chunks that are read before the walk goes on with them.
constexpr size_t batch = 16;
// Instructions of an import stub.
constexpr size_t longest_stub = 5;

using Space = std::optional<uint32_t>;
// A thread or CPU of a lane.
using ContextKey = std::pair<uint32_t, uint64_t>;

// Adds a call whose arguments `read` tells by their positions. False when there are
// too many calls.
template <typename Read>
bool add_call(AllocatorCalls &calls, size_t limit, AllocatorCall call, Read read)
{
    if (calls.list.size() == limit)
    {
        calls.is_limited = true;
        return false;
    }
    const AllocatorRule &rule = calls.functions[call.function].rule;
    const auto find = [&](uint8_t position)
    { return position == AllocatorRule::none ? unknown : read(position); };
    call.pointer = find(rule.pointer);
    call.size = find(rule.size);
    if (rule.count != AllocatorRule::none && call.size != unknown)
    {
        const uint64_t count = find(rule.count);
        const bool is_known = count != unknown && (!count || call.size < unknown / count);
        call.size = is_known ? call.size * count : unknown;
    }
    calls.list.push_back(call);
    return true;
}

// ---- Functions of the program ----

class ProgramCallFinder
{
  public:
    // Adds the calls of the functions that the result has.
    ProgramCallFinder(const Store &store, AllocatorCalls &result, size_t limit, Progress *progress)
        : store_(store), result_(result), limit_(limit), progress_(progress)
    {
    }

    void find()
    {
        // Without registers, no name of a function would help.
        if (!store_.recording().config().has(rxt::Capability::registers))
            throw UnavailableError("the recording has no registers");
        if (result_.functions.empty())
            return;
        calls_ = &store_.invocations(progress_);
        find_code();
        std::map<size_t, std::vector<size_t>> wanted;
        for (size_t number = 0; number < codes_.size(); ++number)
            for (const size_t segment : codes_[number].query.segments())
                wanted[segment].push_back(number);
        const std::vector<std::pair<size_t, std::vector<size_t>>> segments(wanted.begin(),
                                                                           wanted.end());
        if (progress_)
            progress_->start(segments.size());
        for (size_t at = 0; at < segments.size() && !result_.is_limited; at += batch)
        {
            std::vector<std::vector<Entry>> found(std::min(batch, segments.size() - at));
            for_each_parallel(found.size(),
                              [&](size_t number)
                              {
                                  Progress::step(progress_, 1);
                                  const auto &[segment, codes] = segments[at + number];
                                  found[number] = read_segment(segment, codes);
                              });
            std::vector<Entry> entries;
            for (std::vector<Entry> &part : found)
                for (Entry &entry : part)
                    if (is_outer(entry))
                        entries.push_back(std::move(entry));
            add_entries(entries);
        }
    }

  private:
    // One of the functions, or what its import stub reached in another image.
    struct Code
    {
        uint32_t function = 0;
        Query query;
        // Missing until the first call.
        std::optional<bool> is_windows;
    };
    // Execution came to the first instruction of a function.
    struct Entry
    {
        uint64_t event = 0;
        size_t code = 0;
        uint8_t mode = 0;
        uint64_t address = 0;
        // The one that was entered, or in which the jump was. Without a number when the
        // recording does not tell.
        Invocation invocation;
        // The call, or the jump.
        uint64_t caller = 0;
    };

    void find_code()
    {
        const History &history = store_.history(progress_);
        const CallPlaces places(store_, progress_);
        std::unordered_multimap<uint64_t, uint32_t> named;
        for (uint32_t number = 0; number < result_.functions.size(); ++number)
        {
            const Filter &code = result_.functions[number].code;
            codes_.push_back({number, Query(store_, code, progress_), {}});
            const uint64_t address = code.addresses.front().first;
            if (code.images.empty())
                named.emplace(address, number);
            for (const uint32_t image : code.images)
                named.emplace(history.images()[image].module.base + address, number);
        }
        const auto find = [&](const CallEdge &edge, uint64_t address) -> std::optional<uint32_t>
        {
            const auto [begin, end] = named.equal_range(address);
            for (auto entry = begin; entry != end; ++entry)
                if (places.has(result_.functions[entry->second].code, edge.first, edge.space,
                               address))
                    return entry->second;
            return std::nullopt;
        };
        // Functions that only a stub names.
        std::set<std::pair<Space, uint64_t>> known;
        for (const CallEdge &edge : calls_->edges())
        {
            Progress::check(progress_);
            if (!edge.target || !edge.reached || find(edge, *edge.reached))
                continue;
            const std::optional<uint32_t> function = find(edge, *edge.target);
            if (!function)
                continue;
            // Within its own image, a stub looks for the function, or a function does
            // something else.
            const std::optional<uint32_t> stub = places.image(edge.first, edge.space, *edge.target),
                                          image =
                                              places.image(edge.first, edge.space, *edge.reached);
            if (!stub || !image || stub == image ||
                !known.emplace(edge.space, *edge.reached).second)
                continue;
            Filter code;
            code.addresses = {{*edge.reached, *edge.reached}};
            if (edge.space)
                code.spaces = {*edge.space};
            codes_.push_back({*function, Query(store_, std::move(code), progress_), {}});
        }
        for (const CallEdge &edge : calls_->edges())
            if (edge.target && edge.reached &&
                (known.count({edge.space, *edge.reached}) || find(edge, *edge.reached)))
                stubs_.emplace(edge.space, *edge.target);
    }

    std::vector<Entry> read_segment(size_t segment, const std::vector<size_t> &codes) const
    {
        const std::shared_ptr<const Section> section = store_.section(segment);
        std::vector<Entry> entries;
        for (const size_t code : codes)
            for (const uint32_t position : codes_[code].query.positions(segment, section))
            {
                const Execution execution = store_.execution(segment, *section, position);
                Entry entry;
                entry.event = execution.event;
                entry.code = code;
                entry.mode = execution.form->mode;
                entry.address = execution.form->address;
                if (const uint64_t number = calls_->at(execution.event))
                    entry.invocation = calls_->get(number);
                entry.caller = find_caller(entry, execution);
                entries.push_back(std::move(entry));
            }
        std::stable_sort(entries.begin(), entries.end(), [](const Entry &one, const Entry &other)
                         { return one.event < other.event; });
        return entries;
    }

    uint64_t find_caller(const Entry &entry, const Execution &execution) const
    {
        const Invocation &invocation = entry.invocation;
        // The first call through a stub can come from code that looks for the function.
        const bool is_call =
            invocation.kind == Invocation::Kind::call &&
            (invocation.first == entry.event || invocation.reached == entry.address ||
             (invocation.target && stubs_.count({invocation.space, *invocation.target})));
        if (is_call)
            return *invocation.caller;
        const std::optional<Execution> jump = find_before(execution);
        // It can be the one of a stub, to which the program jumped.
        std::optional<Execution> before = jump;
        for (size_t length = 0; before && length < longest_stub; ++length)
        {
            const uint64_t address = before->form->address;
            before = find_before(*before);
            if (before && stubs_.count({invocation.space, address}))
                return before->event;
        }
        return jump ? jump->event : entry.event;
    }

    // What its thread or CPU executed before it.
    std::optional<Execution> find_before(const Execution &execution) const
    {
        if (!execution.event)
            return std::nullopt;
        const Execution before = store_.execution(execution.event - 1);
        if (before.lane == execution.lane && before.context == execution.context)
            return before;
        Filter filter;
        filter.lane = execution.lane;
        filter.context = execution.context;
        const std::optional<uint64_t> event = Query(store_, filter).previous(execution.event);
        return event ? std::optional<Execution>(store_.execution(*event)) : std::nullopt;
    }

    // Whether none of the functions was running in this context.
    bool is_outer(const Entry &entry)
    {
        const Invocation &invocation = entry.invocation;
        if (!invocation.number)
        {
            ++result_.unknown;
            return false;
        }
        uint64_t &busy = busy_[{invocation.lane, invocation.context}];
        if (entry.event < busy)
            return false;
        // How long it runs is not known when nothing is known to have called it.
        busy = invocation.kind == Invocation::Kind::start ? entry.event + 1
               : invocation.last                          ? *invocation.last + 1
                                                          : unknown;
        return true;
    }

    void add_entries(const std::vector<Entry> &entries)
    {
        std::vector<Invocation> calls;
        std::vector<const Prototype *> prototypes;
        for (const Entry &entry : entries)
        {
            // The arguments are where it begins, whatever was before it.
            calls.push_back(entry.invocation);
            calls.back().first = entry.event;
            prototypes.push_back(find_prototype(entry));
        }
        const std::vector<CallValues> values =
            read_call_values(store_, calls, prototypes, progress_);
        for (size_t at = 0; at < entries.size(); ++at)
        {
            const Invocation &invocation = calls[at];
            AllocatorCall call;
            call.function = codes_[entries[at].code].function;
            call.lane = invocation.lane;
            call.context = invocation.context;
            call.space = invocation.space;
            call.event = entries[at].caller;
            if (invocation.kind != Invocation::Kind::start)
                call.last = invocation.last.value_or(unknown);
            // Without a next instruction, nothing of its caller was recorded later.
            call.next = calls_->came_back_at(entries[at].invocation)
                            .value_or(invocation.last.value_or(entries[at].event));
            if (const std::optional<ObservedValue> &value = values[at].result)
                call.value = value->number();
            const std::vector<std::optional<ObservedValue>> &arguments = values[at].arguments;
            add_call(result_, limit_, call,
                     [&](uint8_t position)
                     {
                         return position < arguments.size() && arguments[position]
                                    ? arguments[position]->number()
                                    : unknown;
                     });
        }
    }

    // Null for an instruction set whose rules are not known.
    const Prototype *find_prototype(const Entry &entry)
    {
        Code &code = codes_[entry.code];
        const AllocatorFunction &function = result_.functions[code.function];
        if (!code.is_windows)
        {
            const Invocation &invocation = entry.invocation;
            const std::optional<uint32_t> image =
                store_.history().find_image(invocation.lane, store_.instruction_of(entry.event),
                                            invocation.space, entry.address);
            const rxt::ImageFormat format =
                image ? store_.history().images()[*image].module.format : function.format;
            code.is_windows = format == rxt::ImageFormat::pe;
        }
        const auto [found, is_new] =
            prototypes_.try_emplace({code.function, entry.mode, *code.is_windows});
        if (is_new)
            found->second =
                allocator_prototype(function.rule, store_.recording().config().architecture.isa,
                                    entry.mode, *code.is_windows);
        return found->second ? &*found->second : nullptr;
    }

    const Store &store_;
    AllocatorCalls &result_;
    const size_t limit_;
    Progress *const progress_;
    const Invocations *calls_ = nullptr;
    std::vector<Code> codes_;
    // Import stubs of the functions.
    std::set<std::pair<Space, uint64_t>> stubs_;
    // The event behind the last call of a context.
    std::map<ContextKey, uint64_t> busy_;
    std::map<std::tuple<uint32_t, uint8_t, bool>, std::optional<Prototype>> prototypes_;
};

// ---- Functions that the emulator carried out ----

class EmulatedCallFinder
{
  public:
    // Adds to a result that has the calls of the program.
    EmulatedCallFinder(const Store &store, AllocatorCalls &result, size_t limit, Progress *progress)
        : store_(store), result_(result), limit_(limit), progress_(progress)
    {
    }

    void find()
    {
        for (const AllocatorCall &call : result_.list)
            if (call.last != unknown)
                running_[{call.lane, call.context}].emplace_back(call.event, call.last);
        const History &history = store_.history(progress_);
        const KindSet wanted{Kind::system_call, Kind::system_return};
        std::vector<size_t> segments;
        for (size_t number = 0; number < store_.segments().size(); ++number)
            if (history.chunk_kinds(number).all().meets(wanted))
                segments.push_back(number);
        SettingReader settings(store_, progress_);
        for (size_t at = 0; at < segments.size() && !result_.is_limited; at += batch)
        {
            std::vector<std::vector<Happened>> found(std::min(batch, segments.size() - at));
            for_each_parallel(found.size(),
                              [&](size_t number)
                              {
                                  Progress::check(progress_);
                                  found[number] = read_events(segments[at + number]);
                              });
            for (size_t number = 0; number < found.size(); ++number)
                for (const Happened &event : found[number])
                    add_event(store_.segments()[segments[at + number]], event, settings);
        }
    }

  private:
    // The emulator began with a function or finished it.
    struct Happened
    {
        uint32_t position = 0;
        std::variant<rxt::CallEvent, rxt::ReturnEvent> what;
    };

    std::vector<Happened> read_events(size_t segment) const
    {
        std::vector<Happened> found;
        const rxt::Chunk chunk = store_.chunk(segment);
        for (const rxt::Event &event : chunk.events())
        {
            const std::optional<Kind> kind = kind_of(event);
            if (kind != Kind::system_call && kind != Kind::system_return)
                continue;
            std::optional<rxt::SystemEvent> system = rxt::decode_system_event(event);
            if (!system)
                continue;
            // Calls of the operating system have numbers.
            if (auto *const call = std::get_if<rxt::CallEvent>(&*system))
            {
                if (!call->number && find_allocator(call->name))
                    found.push_back({event.position, std::move(*call)});
            }
            else if (auto *const end = std::get_if<rxt::ReturnEvent>(&*system))
            {
                if (!end->number)
                    found.push_back({event.position, std::move(*end)});
            }
        }
        return found;
    }

    void add_event(const Store::Segment &segment, const Happened &event, SettingReader &settings)
    {
        // Among the instructions of the lane. The next one can be in another chunk.
        const uint64_t instruction =
            store_.recording().lanes()[segment.lane].chunks[segment.chunk].base + event.position;
        if (const auto *const end = std::get_if<rxt::ReturnEvent>(&event.what))
        {
            const auto waiting = waiting_.find({segment.lane, end->context});
            if (waiting == waiting_.end())
                return;
            AllocatorCall &call = result_.list[waiting->second];
            call.value = end->value;
            call.next = store_.event_of(segment.lane, instruction).value_or(call.event);
            waiting_.erase(waiting);
            return;
        }
        const rxt::CallEvent &called = std::get<rxt::CallEvent>(event.what);
        const ContextKey context{segment.lane, called.context};
        const std::optional<uint64_t> caller =
            instruction ? store_.event_of(segment.lane, instruction - 1) : std::nullopt;
        if (!caller)
        {
            ++result_.unknown;
            return;
        }
        // One of the functions of the program can have called it.
        if (is_running(context, *caller))
            return;
        AllocatorCall call;
        call.function = find_function(called.name);
        call.lane = segment.lane;
        call.context = called.context;
        call.space = settings.setting(*caller).space;
        call.event = call.last = call.next = *caller;
        const std::vector<uint64_t> &arguments = called.arguments;
        if (add_call(result_, limit_, call, [&](uint8_t position)
                     { return position < arguments.size() ? arguments[position] : unknown; }))
            waiting_[context] = result_.list.size() - 1;
    }

    // Whether one of the functions of the program was running in this context.
    bool is_running(const ContextKey &context, uint64_t event) const
    {
        const auto found = running_.find(context);
        if (found == running_.end())
            return false;
        const auto after =
            std::upper_bound(found->second.begin(), found->second.end(), std::pair(event, unknown));
        return after != found->second.begin() && std::prev(after)->second >= event;
    }

    uint32_t find_function(const std::string &name)
    {
        const auto [entry, is_new] = numbers_.try_emplace(name, uint32_t(result_.functions.size()));
        if (is_new)
            result_.functions.push_back({name, *find_allocator(name), {}, {}});
        return entry->second;
    }

    const Store &store_;
    AllocatorCalls &result_;
    const size_t limit_;
    Progress *const progress_;
    // First and last events of all calls of a context that the program carried out.
    std::map<ContextKey, std::vector<std::pair<uint64_t, uint64_t>>> running_;
    // Positions in the list of what the emulator has not finished.
    std::map<ContextKey, size_t> waiting_;
    std::map<std::string, uint32_t> numbers_;
};
} // namespace

AllocatorCalls find_allocator_calls(const Store &store,
                                    const std::vector<AllocatorFunction> &functions, size_t limit,
                                    Progress *progress)
{
    AllocatorCalls result;
    result.functions = functions;
    std::exception_ptr problem;
    try
    {
        ProgramCallFinder(store, result, limit, progress).find();
    }
    catch (const UnavailableError &)
    {
        problem = std::current_exception();
    }
    EmulatedCallFinder(store, result, limit, progress).find();
    if (problem && result.functions.size() == functions.size())
        std::rethrow_exception(problem);
    return result;
}
} // namespace chernobog::trace
