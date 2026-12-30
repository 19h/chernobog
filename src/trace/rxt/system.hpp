#pragma once
#include "chunk.hpp"
#include "trace/sha256.hpp"
#include <variant>

// What the system around the recorded instructions does: which process and
// address space they belong to, what is loaded there, and what happens between
// two instructions. These are the events from `EventCode::first_optional` on.
// They do not change how a chunk is read.
namespace chernobog::trace::rxt
{
// The instructions that follow belong to this process and this address space of
// an emulated operating system. No other address space of the lane has the same
// number, not even a later one of the same process.
struct ProcessEvent
{
    uint64_t process = 0, space = 0;
};

// Translation tables of a CPU.
struct Tables
{
    // Physical addresses of the first table, and of that for the upper half of
    // the addresses on processors that have two.
    uint64_t root = 0, upper = 0;
    // The PCID or ASID.
    uint64_t tag = 0;
};

// The CPU of a machine reads the instructions that follow through these tables,
// or without translation. An operating system can use the same tables for
// several processes, and later for another one.
struct TranslationEvent
{
    std::optional<Tables> tables;
};

// The instructions that follow have this privilege. The number is that of the
// processor.
struct PrivilegeEvent
{
    uint64_t level = 0;
};

enum class ImageFormat : uint8_t
{
    // Also one that this version does not know.
    unknown = 0,
    elf = 1,
    mach_o = 2,
    pe = 3,
    // A file with many linked images, which macOS and iOS share between
    // processes.
    dyld_cache = 4
};

// An image file is loaded into the current address space.
struct Module
{
    // No other module of the lane has this number, not even the same image that
    // is loaded again.
    uint64_t number = 0;
    // Address of the first byte, and the bytes from there to the last one.
    // Parts of the range can belong to something else.
    uint64_t base = 0, size = 0;
    // Address of the first byte for which the image was linked.
    uint64_t preferred = 0;
    // The program that the process runs, or the image that was named for a
    // machine.
    bool is_program = false;
    ImageFormat format = ImageFormat::unknown;
    // GNU build ID, UUID, or GUID and age, as they are in the file. It can be
    // empty.
    std::vector<uint8_t> identity;
    // SHA-256 of the file.
    std::optional<Digest> digest;
    std::string path;
};

struct UnloadEvent
{
    uint64_t module = 0;
};

// What can be done with mapped memory.
namespace access
{
enum : uint8_t
{
    read = 1,
    write = 2,
    execute = 4,
    // Other processes can see what is written.
    shared = 8,
    all = 15
};
}

// Memory is mapped into the current address space, instead of what was there.
struct MapEvent
{
    uint64_t address = 0, length = 0;
    uint8_t access = 0;
    // Position of the first byte in the file that is mapped.
    std::optional<uint64_t> offset;
    // Path of the file, or the purpose of the memory. It can be empty.
    std::string name;
};

struct UnmapEvent
{
    uint64_t address = 0, length = 0;
};

struct ProtectEvent
{
    uint64_t address = 0, length = 0;
    uint8_t access = 0;
};

// The last instruction of a context has called something that the emulator does
// itself: the operating system, or a function of a library.
struct CallEvent
{
    uint64_t context = 0;
    // Missing for a function of a library.
    std::optional<uint64_t> number;
    // Empty when none is known.
    std::string name;
    std::vector<uint64_t> arguments;
};

// The context goes on after its call.
struct ReturnEvent
{
    uint64_t context = 0;
    std::optional<uint64_t> number;
    // Whether the value is known to be an error.
    bool has_failed = false;
    uint64_t value = 0;
};

enum class Cause : uint8_t
{
    unknown = 0,
    // The last instruction of the context raised it.
    instruction = 1,
    interrupt = 2,
    signal = 3,
    // The last call of the context raised it.
    call = 4
};

// The context was interrupted and continues with a handler, if there is one.
struct ExceptionEvent
{
    uint64_t context = 0;
    Cause cause = Cause::unknown;
    // Vector, cause, status or signal.
    uint64_t number = 0;
    // Error code, syndrome or the code of a signal.
    uint64_t detail = 0;
    // The address whose access failed.
    std::optional<uint64_t> address;
    // Where the context was interrupted.
    uint64_t source = 0;
    std::string name;
};

// The context gets back the state from before its last exception.
struct ResumeEvent
{
    uint64_t context = 0;
};

// How a thread or a process came to its end.
struct Ending
{
    // By a signal or an exception with the number `status`, not by itself.
    bool is_killed = false;
    uint64_t status = 0;
};

struct ThreadEvent
{
    uint64_t context = 0;
    // Missing when the thread starts.
    std::optional<Ending> ending;
};

// The process has ended with all its threads.
struct ProcessEndEvent
{
    uint64_t process = 0;
    Ending ending;
};

enum class CpuChange : uint8_t
{
    started = 1,
    stopped = 2,
    reset = 3,
    // It was saved in a snapshot, which does not change it.
    saved = 4
};

// The machine has done something with one of its CPUs.
struct CpuEvent
{
    uint64_t context = 0;
    CpuChange change = CpuChange::started;
};

// For which translation tables something is so. When several of them say where a
// page is, the first kind counts.
enum class Reach : uint8_t
{
    // Those with the same root.
    root = 0,
    // Those with the same upper root.
    upper = 1,
    everywhere = 2
};

// Where a virtual page of a machine is.
struct Place
{
    // The physical address divided by `page_size`.
    uint64_t frame = 0;
    // Something else than memory answers there.
    bool is_device = false;

    bool operator==(const Place &other) const
    {
        return frame == other.frame && is_device == other.is_device;
    }
};

// From here on, a virtual page has this place for the tables that are in use.
struct PageEvent
{
    // The address divided by `page_size`.
    uint64_t number = 0;
    Reach reach = Reach::root;
    // Missing when the page is not mapped any more.
    std::optional<Place> place;
};

// Physical memory was changed by something else than an instruction, for example
// by a device.
struct StoreEvent
{
    uint64_t address = 0, length = 0;
    // The contents, which live as long as those of the event. Empty when they
    // are not known.
    Bytes bytes;
};

// A place in the contents of memory that a lane has, see `ContentsReader`.
struct ContentsPlace
{
    // `Lane::id`, which need not be the lane of the event.
    uint32_t lane = 0;
    uint64_t offset = 0;
};

// The recorder has looked at memory that instructions need not have used. This
// tells what it had there, but no change. The addresses are those of the physical
// memory in a machine whose pages the recording knows, and otherwise those of the
// current address space.
struct ContentsEvent
{
    uint64_t address = 0, length = 0;
    // Missing when there are only zeros.
    std::optional<ContentsPlace> place;
};

struct SystemRegister
{
    // Such as "cr3".
    std::string name;
    // Least significant byte first.
    std::vector<uint8_t> bytes;
};

// What a CPU has in registers that have no cells. Nothing tells when they change.
struct SystemRegistersEvent
{
    uint64_t context = 0;
    std::vector<SystemRegister> registers;
};

using SystemEvent =
    std::variant<ProcessEvent, TranslationEvent, PrivilegeEvent, Module, UnloadEvent, MapEvent,
                 UnmapEvent, ProtectEvent, CallEvent, ReturnEvent, ExceptionEvent, ResumeEvent,
                 ThreadEvent, ProcessEndEvent, CpuEvent, PageEvent, StoreEvent, ContentsEvent,
                 SystemRegistersEvent>;

// Nothing for an event of another kind, and for one that this version does not
// know. Throws FormatError when the event is damaged.
std::optional<SystemEvent> decode_system_event(const Event &event);

// The codes of the events that change what later instructions find.
namespace system_code
{
enum : uint16_t
{
    process = 64,
    translation = 65,
    privilege = 66,
    loaded = 67,
    unloaded = 68,
    mapped = 69,
    unmapped = 70,
    is_protected = 71,
    called = 72,
    returned = 73,
    exception = 74,
    resumed = 75,
    thread = 76,
    process_ended = 77,
    cpu = 78,
    page = 79,
    stored = 80,
    contents = 81,
    registers = 82
};
}
} // namespace chernobog::trace::rxt
