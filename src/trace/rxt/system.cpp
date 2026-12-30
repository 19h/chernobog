#include "system.hpp"
#include <algorithm>

namespace chernobog::trace::rxt
{
namespace
{
std::optional<uint64_t> read_optional(Cursor &cursor)
{
    if (!cursor.below(2, "optional number"))
        return std::nullopt;
    return cursor.varint();
}

uint8_t read_access(Cursor &cursor) { return uint8_t(cursor.varint() & access::all); }

Ending read_ending(uint64_t code, Cursor &cursor)
{
    if (code != 1 && code != 2)
        fail_invalid("end of a thread or process");
    return {code == 2, cursor.varint()};
}

Module read_module(Cursor &cursor)
{
    Module module;
    module.number = cursor.varint();
    module.base = cursor.varint();
    module.size = cursor.varint();
    module.preferred = cursor.varint();
    module.is_program = cursor.varint() & 1;
    const uint64_t format = cursor.varint();
    if (format <= uint64_t(ImageFormat::dyld_cache))
        module.format = ImageFormat(format);
    const Bytes identity = cursor.take(cursor.count(1));
    module.identity.assign(identity.begin(), identity.end());
    const Bytes digest = cursor.take(cursor.count(1));
    if (digest.size)
    {
        module.digest.emplace();
        if (digest.size != module.digest->size())
            fail_invalid("digest of a module");
        std::copy(digest.begin(), digest.end(), module.digest->begin());
    }
    module.path = cursor.text();
    return module;
}

ExceptionEvent read_exception(Cursor &cursor)
{
    ExceptionEvent exception;
    exception.context = cursor.varint();
    const uint64_t cause = cursor.varint();
    if (cause <= uint64_t(Cause::call))
        exception.cause = Cause(cause);
    exception.number = cursor.varint();
    exception.detail = cursor.varint();
    exception.address = read_optional(cursor);
    exception.source = cursor.varint();
    exception.name = cursor.text();
    return exception;
}

PageEvent read_page(Cursor &cursor)
{
    // The lower bits of the flags are the kind of tables.
    constexpr uint64_t mapped = 4, device = 8;
    PageEvent page;
    page.number = cursor.varint();
    const uint64_t flags = cursor.varint();
    if (flags % mapped > uint64_t(Reach::everywhere))
        fail_invalid("kind of translation tables");
    page.reach = Reach(flags % mapped);
    if (flags & mapped)
        page.place = Place{cursor.varint(), (flags & device) != 0};
    return page;
}

StoreEvent read_store(Cursor &cursor)
{
    StoreEvent store;
    store.address = cursor.varint();
    store.length = cursor.varint();
    store.bytes = cursor.take(cursor.count(1));
    if (store.bytes.size && store.bytes.size != store.length)
        fail_invalid("contents of physical memory");
    return store;
}

ContentsEvent read_contents(Cursor &cursor)
{
    ContentsEvent contents;
    contents.address = cursor.varint();
    contents.length = cursor.varint();
    // Zero stands for memory that has only zeros, and others are one above the
    // number of a lane.
    if (const uint64_t lane = cursor.below((uint64_t(1) << 32) + 1, "lane"))
        contents.place = ContentsPlace{uint32_t(lane - 1), cursor.varint()};
    return contents;
}

SystemRegistersEvent read_registers(Cursor &cursor)
{
    SystemRegistersEvent event;
    event.context = cursor.varint();
    event.registers.resize(cursor.count(2));
    for (SystemRegister &entry : event.registers)
    {
        entry.name = cursor.text();
        const Bytes bytes = cursor.take(cursor.count(1));
        entry.bytes.assign(bytes.begin(), bytes.end());
    }
    return event;
}
} // namespace

// Later versions can add fields to the end of an event, so that bytes may be
// left over. Braces read the fields in their order.
std::optional<SystemEvent> decode_system_event(const Event &event)
{
    Cursor cursor(event.bytes);
    switch (uint16_t(event.code))
    {
    case system_code::process:
        return ProcessEvent{cursor.varint(), cursor.varint()};
    case system_code::translation:
        if (!cursor.below(2, "translation tables"))
            return TranslationEvent{};
        return TranslationEvent{Tables{cursor.varint(), cursor.varint(), cursor.varint()}};
    case system_code::privilege:
        return PrivilegeEvent{cursor.varint()};
    case system_code::loaded:
        return read_module(cursor);
    case system_code::unloaded:
        return UnloadEvent{cursor.varint()};
    case system_code::mapped:
        return MapEvent{cursor.varint(), cursor.varint(), read_access(cursor),
                        read_optional(cursor), cursor.text()};
    case system_code::unmapped:
        return UnmapEvent{cursor.varint(), cursor.varint()};
    case system_code::is_protected:
        return ProtectEvent{cursor.varint(), cursor.varint(), read_access(cursor)};
    case system_code::called:
    {
        CallEvent call{cursor.varint(), read_optional(cursor), cursor.text(), {}};
        call.arguments.resize(cursor.count(1));
        for (uint64_t &argument : call.arguments)
            argument = cursor.varint();
        return call;
    }
    case system_code::returned:
        return ReturnEvent{cursor.varint(), read_optional(cursor), (cursor.varint() & 1) != 0,
                           cursor.varint()};
    case system_code::exception:
        return read_exception(cursor);
    case system_code::resumed:
        return ResumeEvent{cursor.varint()};
    case system_code::thread:
    {
        ThreadEvent thread{cursor.varint(), {}};
        if (const uint64_t code = cursor.varint())
            thread.ending = read_ending(code, cursor);
        return thread;
    }
    case system_code::process_ended:
    {
        const uint64_t process = cursor.varint();
        const uint64_t code = cursor.varint();
        return ProcessEndEvent{process, read_ending(code, cursor)};
    }
    case system_code::cpu:
    {
        const uint64_t context = cursor.varint();
        const uint64_t change = cursor.varint();
        if (change < uint64_t(CpuChange::started) || change > uint64_t(CpuChange::saved))
            return std::nullopt;
        return CpuEvent{context, CpuChange(change)};
    }
    case system_code::page:
        return read_page(cursor);
    case system_code::stored:
        return read_store(cursor);
    case system_code::contents:
        return read_contents(cursor);
    case system_code::registers:
        return read_registers(cursor);
    default:
        return std::nullopt;
    }
}
} // namespace chernobog::trace::rxt
