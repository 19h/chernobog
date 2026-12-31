"""Recordings of the current database, for scripts.

    from chernobog_trace import TraceSession

    session = TraceSession.current()
    recording = session.attach("run.rxt")
    for event in recording.events(address=0x401200):
        print(event.sequence, event.state().registers["rax"])

Every object asks the plugin what the functions chernobog_trace_NAME answer, so that the results
are the same as those of the windows and of the chernobog-trace command. Options that are not
named here have the names of these functions. Like all functions of IDA, they can only be used
in the main thread.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import (
    Any,
    Callable,
    Dict,
    Generic,
    Iterable,
    Iterator,
    List,
    Optional,
    Tuple,
    Type,
    TypeVar,
    Union,
)

import ida_ida

from . import question
from .question import NoRecording, TraceCancelled, TraceError
from .records import (
    Allocation,
    CallCount,
    CheckedClaim,
    CodeVersion,
    Context,
    Difference,
    Event,
    ExecutedCode,
    ExecutedFunction,
    ExecutedRange,
    FunctionCalls,
    Invocation,
    MemoryRun,
    MemoryUse,
    Module,
    Row,
    SolverCheck,
    Space,
    Text,
    ValueAt,
    ValueCount,
    Window,
    make_rows,
    to_number,
)

Kind = TypeVar("Kind", bound=Row)
# Told how much is done, and how much there is if that is known. Returning False cancels.
ProgressCallback = Callable[[int, Optional[int]], Any]
# An address, or range(first, end), or a list of both.
Addresses = Union[int, str, range, Iterable[Union[int, str, range]]]

ROWS_AT_ONCE = 1000
# Milliseconds between two reports while a recording is loaded.
WAIT = 100


# ---- Questions ----


def prepare(value: Any) -> Any:
    """An option as the plugin takes it."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, range):
        if value.step != 1:
            raise question.make_error("invalid", "a range of addresses or events has no step")
        return "%#x:%#x" % (value.start, value.stop)
    if isinstance(value, int):
        # Not every number of JSON can be this large.
        return value if abs(value) < 1 << 53 else "%#x" % value
    if isinstance(value, dict):
        return {name: prepare(entry) for name, entry in value.items()}
    if isinstance(value, Recording):
        return value.number
    if not isinstance(value, str) and isinstance(value, Iterable):
        return [prepare(entry) for entry in value]
    return value


def report(progress: Optional[ProgressCallback], done: int, total: Optional[int]) -> None:
    if progress is not None and progress(done, total) is False:
        raise TraceCancelled("cancelled", "the caller has cancelled this")


def without_rows(answer: Dict[str, Any]) -> Dict[str, Any]:
    return {name: value for name, value in answer.items() if name not in ("rows", "next")}


class Rows(Generic[Kind]):
    """Rows of an answer. They are asked for in parts while somebody goes through them.

    `limit` is for all parts together. Each `for` begins again.
    """

    def __init__(
        self,
        recording: Any,
        kind: Type[Kind],
        name: str,
        options: Dict[str, Any],
        limit: Optional[int] = None,
        progress: Optional[ProgressCallback] = None,
    ):
        self.recording, self.kind, self.name = recording, kind, name
        self.options, self.limit, self.progress = options, limit, progress

    def ask(self, **options: Any) -> Dict[str, Any]:
        return self.recording.ask(self.name, **{**self.options, **options})

    def __iter__(self) -> Iterator[Kind]:
        done = 0
        options: Dict[str, Any] = {}
        while self.limit is None or done < self.limit:
            most = ROWS_AT_ONCE if self.limit is None else min(ROWS_AT_ONCE, self.limit - done)
            answer = self.ask(limit=most, **options)
            for row in answer["rows"]:
                yield self.kind(self.recording, row)
            done += len(answer["rows"])
            total = self.find_total(answer)
            if total is not None and self.limit is not None:
                total = min(total, self.limit)
            report(self.progress, done, total)
            if answer["next"] is None:
                return
            options = {"from": answer["next"]}

    def find_total(self, answer: Dict[str, Any]) -> Optional[int]:
        """How many rows there are, if the plugin tells this together with some of them."""
        return answer.get("count")

    def first(self) -> Optional[Kind]:
        """The first row, or None when there is none."""
        rows = self.ask(limit=1)["rows"]
        return self.kind(self.recording, rows[0]) if rows else None

    def facts(self) -> Dict[str, Any]:
        """What the answer has besides its rows."""
        return without_rows(self.ask(limit=0))

    def count(self) -> int:
        """How many rows there are without the limit."""
        total = self.find_total(self.facts())
        if total is None:
            everything = Rows(self.recording, self.kind, self.name, self.options)
            total = sum(1 for _row in everything)
        return total


class Events(Rows[Event]):
    """Executed instructions, in their order or with reversed() from the last one."""

    def __reversed__(self) -> Iterator[Event]:
        done, before = 0, self.recording.instructions
        while before is not None and (self.limit is None or done < self.limit):
            most = ROWS_AT_ONCE if self.limit is None else min(ROWS_AT_ONCE, self.limit - done)
            answer = self.ask(limit=most, before=before)
            for row in reversed(answer["rows"]):
                yield Event(self.recording, row)
            done += len(answer["rows"])
            report(self.progress, done, None)
            before = answer["next"]

    def count(self) -> int:
        return self.ask(count=True)["count"]


class CountedCalls(Rows[Kind]):
    """Rows that each stand for several calls."""

    def find_total(self, answer: Dict[str, Any]) -> Optional[int]:
        return None

    def calls(self) -> int:
        """The sum of all calls."""
        return self.facts()["count"]


class Coverage(Rows[ExecutedCode]):
    """The addresses at which something ran."""

    def summary(self) -> Dict[str, Any]:
        """How many addresses and executions there are, and how many have other code."""
        return self.ask(count=True)["coverage"]

    def count(self) -> int:
        return self.summary()["addresses"]

    def ranges(self) -> Rows[ExecutedRange]:
        """The same with one row for adjacent instructions."""
        return self.others(ExecutedRange, ranges=True)

    def functions(self, unobserved: bool = False) -> Rows[ExecutedFunction]:
        """The same for each function of the database, or also for those that did not run."""
        return self.others(ExecutedFunction, functions=True, unobserved=unobserved)

    def others(self, kind: Type[Kind], **options: Any) -> Rows[Kind]:
        merged = {**self.options, **options}
        return Rows(self.recording, kind, self.name, merged, self.limit, self.progress)


class ObservedValues(Rows[ValueCount]):
    """The values that a place had, the most frequent ones first."""

    def summary(self) -> Dict[str, Any]:
        """How many executions had a known value, and the lowest and highest one."""
        facts = self.facts()
        names = ("known", "unknown", "absent", "distinct", "size", "first", "last")
        found = {name: facts[name] for name in names}
        for name in ("lowest", "highest", "lowest_signed", "highest_signed"):
            found[name] = to_number(facts[name])
        return found


# ---- The state at an event ----


class Registers(Mapping):
    """Registers at an event. One that the recording does not have is None.

    Parts such as `eax` and other names such as `x30` can be used, too.
    """

    def __init__(self, rows: List[Dict[str, Any]], moment: str):
        self.whole: Dict[str, Optional[int]] = {}
        self.parts: Dict[str, Optional[int]] = {}
        for row in rows:
            self.whole[row["register"]] = to_number(row[moment])
            if row["usual"]:
                self.parts[row["usual"].lower()] = to_number(row[moment])
            for part in row["parts"]:
                self.parts[part["register"].lower()] = to_number(part[moment])

    def __getitem__(self, name: str) -> Optional[int]:
        name = name.lower()
        return self.whole[name] if name in self.whole else self.parts[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self.whole)

    def __len__(self) -> int:
        return len(self.whole)

    def __repr__(self) -> str:
        shown = ("%s=%s" % (name, hex_or_unknown(value)) for name, value in self.items())
        return "Registers(%s)" % ", ".join(shown)


def hex_or_unknown(value: Optional[int]) -> str:
    return "?" if value is None else "%#x" % value


class Memory:
    """Some bytes of memory at an event."""

    def __init__(self, recording: Any, answer: Dict[str, Any]):
        self.answer = answer
        self.recorded_address: int = int(answer["address"], 0)
        self.size: int = answer["size"]
        self.runs: Tuple[MemoryRun, ...] = make_rows(MemoryRun, recording, answer["rows"])

    @property
    def bytes_or_none(self) -> List[Optional[int]]:
        """One entry for each byte, None for what the recording does not have."""
        found: List[Optional[int]] = []
        for run in self.runs:
            found += [None] * run.size if run.data is None else list(run.data)
        return found

    @property
    def data(self) -> Optional[bytes]:
        """All bytes, or None if some are not known."""
        found = self.bytes_or_none
        return None if None in found else bytes(found)  # type: ignore[arg-type]

    @property
    def is_certain(self) -> bool:
        """Whether nothing can have changed it that the recording does not have."""
        return all(run.is_certain for run in self.runs)

    def __repr__(self) -> str:
        shown = ("??" if byte is None else "%02x" % byte for byte in self.bytes_or_none[:16])
        rest = " ..." if self.size > 16 else ""
        return "Memory(%#x: %s%s)" % (self.recorded_address, " ".join(shown), rest)


class State:
    """What the thread or CPU of an event had when its instruction started."""

    def __init__(self, recording: "Recording", event: int):
        self.recording, self.event = recording, event
        self.answer: Optional[Dict[str, Any]] = None

    def ask_registers(self) -> List[Dict[str, Any]]:
        # A recording never changes.
        if self.answer is None:
            self.answer = self.recording.ask("registers", event=self.event, parts=True)
        return self.answer["rows"]

    @property
    def registers(self) -> Registers:
        return Registers(self.ask_registers(), "before")

    @property
    def registers_after(self) -> Registers:
        """When the instruction had completed."""
        return Registers(self.ask_registers(), "after")

    def memory(
        self,
        address: Optional[int] = None,
        size: int = 16,
        *,
        recorded_address: Optional[int] = None,
        physical_address: Optional[int] = None,
        after: bool = False,
    ) -> Memory:
        """Memory at an address of the database, or at another one of the recording."""
        options = {
            "address": address,
            "recorded_address": recorded_address,
            "physical_address": physical_address,
            "moment": "after" if after else "before",
        }
        answer = self.recording.ask("memory", event=self.event, size=size, **options)
        return Memory(self.recording, answer)

    def uses(
        self, address: Optional[int] = None, size: int = 1, kinds: Any = "all", **options: Any
    ) -> Rows[MemoryUse]:
        """What used some memory in the whole lane: read, write, change, gap or all."""
        limit, progress = options.pop("limit", None), options.pop("progress", None)
        options.update(event=self.event, address=address, size=size, uses=kinds)
        return Rows(self.recording, MemoryUse, "memory", options, limit, progress)

    def callers(self) -> Tuple[Invocation, ...]:
        """What the event was in, the innermost call first."""
        rows = self.recording.ask("calls", at=self.event)["rows"]
        return make_rows(Invocation, self.recording, rows)

    def __repr__(self) -> str:
        return "State(event=%d, %r)" % (self.event, self.registers)


# ---- Recordings ----


class Recording:
    """A recording that is attached to a database.

    Filters are options such as `address`, `reads`, `writes`, `changes`, `type`, `window`,
    `context` and `events`. Addresses are those of the database; the names of options for others
    begin with `recorded_`.
    """

    def __init__(self, session: "TraceSession", number: int):
        self.session, self.number = session, number

    def ask(self, name: str, /, **options: Any) -> Dict[str, Any]:
        """The answer of chernobog_trace_NAME about this recording."""
        return self.session.ask(name, self.number, **options)

    def __repr__(self) -> str:
        return "Recording(%d)" % self.number

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Recording)
            and self.number == other.number
            and self.session == other.session
        )

    def __hash__(self) -> int:
        return hash(self.number)

    # ---- What it is ----

    def status(self) -> Dict[str, Any]:
        return self.ask("status")

    @property
    def name(self) -> str:
        return self.status()["labels"]["name"]

    @property
    def details(self) -> Dict[str, Any]:
        """The format, the profile, what was captured, and whether anything is missing."""
        details = self.status()["details"]
        if details is None:
            raise question.make_error("loading", "the recording is not loaded")
        return details

    @property
    def instructions(self) -> int:
        return self.details["instructions"]

    @property
    def mapping(self) -> str:
        """Whether its program is that of the database, such as `verified` or `ambiguous`."""
        return self.status()["mapping"]

    def wait(self, progress: Optional[ProgressCallback] = None) -> "Recording":
        """Waits until it is loaded."""
        while True:
            status = self.ask("status", wait=WAIT)
            if status["status"] == "ready":
                return self
            if status["status"] != "loading":
                raise question.make_error(status["status"], status["failure"] or "not loaded")
            state = status["progress"] or {"done": 0, "total": None}
            try:
                report(progress, state["done"], state["total"] or None)
            except TraceCancelled:
                self.cancel()
                raise

    def cancel(self) -> None:
        """Stops loading it."""
        self.ask("cancel")

    def select(self, **options: Any) -> "Recording":
        """Makes it active, and chooses its program or a part of it for later questions."""
        self.ask("select", **options)
        return self

    def describe(self, **labels: Any) -> "Recording":
        """Changes its `name`, `tags` and `notes`."""
        self.ask("describe", **labels)
        return self

    def detach(self) -> None:
        self.ask("detach")

    def modules(self) -> Tuple[Module, ...]:
        return make_rows(Module, self, self.ask("modules")["rows"])

    def contexts(self) -> Tuple[Context, ...]:
        """Its threads, or the CPUs of a machine."""
        return make_rows(Context, self, self.ask("contexts")["rows"])

    def spaces(self) -> Tuple[Space, ...]:
        """Its address spaces: a process has another one after it has replaced its program."""
        return make_rows(Space, self, self.ask("contexts")["spaces"])

    def windows(self) -> Tuple[Window, ...]:
        return make_rows(Window, self, self.ask("windows")["rows"])

    # ---- What happened ----

    def rows(self, kind: Type[Kind], name: str, options: Dict[str, Any]) -> Rows[Kind]:
        limit, progress = options.pop("limit", None), options.pop("progress", None)
        return Rows(self, kind, name, options, limit, progress)

    def events(
        self,
        address: Optional[Addresses] = None,
        *,
        limit: Optional[int] = None,
        progress: Optional[ProgressCallback] = None,
        **filters: Any,
    ) -> Events:
        return Events(self, Event, "events", {"address": address, **filters}, limit, progress)

    def event(self, sequence: int) -> Event:
        """The event with this number."""
        only = "%d:%d" % (sequence, sequence + 1)
        found = self.events(events=only, everything=True).first()
        if found is None:
            raise question.make_error("invalid", "there is no event %d" % sequence)
        return found

    def coverage(
        self,
        address: Optional[Addresses] = None,
        *,
        limit: Optional[int] = None,
        progress: Optional[ProgressCallback] = None,
        **filters: Any,
    ) -> Coverage:
        options = {"address": address, **filters}
        return Coverage(self, ExecutedCode, "coverage", options, limit, progress)

    def state_at(self, event: int) -> State:
        """Registers and memory at an event. They are only read when they are used."""
        return State(self, event)

    def values(
        self, address: Optional[int] = None, of: Optional[str] = None, **options: Any
    ) -> ObservedValues:
        """The values of a place at an instruction, such as `eax`, `eax:after` or `read`."""
        limit, progress = options.pop("limit", None), options.pop("progress", None)
        options.update(address=address, of=of)
        return ObservedValues(self, ValueCount, "values", options, limit, progress)

    def value_history(
        self, address: Optional[int] = None, of: Optional[str] = None, **options: Any
    ) -> Rows[ValueAt]:
        """The same values one after the other."""
        options.update(address=address, of=of, history=True)
        return self.rows(ValueAt, "values", options)

    def calls(self, **options: Any) -> Rows[Invocation]:
        """Invocations: `at` an event, `by` another one, or that contain an `address`.

        Without options, those whose caller is not known.
        """
        return self.rows(Invocation, "calls", options)

    def call_counts(self, **options: Any) -> CountedCalls[CallCount]:
        """How often each instruction called each function, the most frequent calls first."""
        limit, progress = options.pop("limit", None), options.pop("progress", None)
        options.update(count=True)
        return CountedCalls(self, CallCount, "calls", options, limit, progress)

    def function_calls(self, **options: Any) -> CountedCalls[FunctionCalls]:
        """How often each function called each other one."""
        limit, progress = options.pop("limit", None), options.pop("progress", None)
        options.update(count=True, functions=True)
        return CountedCalls(self, FunctionCalls, "calls", options, limit, progress)

    def strings(self, **options: Any) -> Rows[Text]:
        return self.rows(Text, "strings", options)

    def allocations(self, **options: Any) -> Rows[Allocation]:
        return self.rows(Allocation, "allocations", options)

    def code_versions(self, **options: Any) -> Rows[CodeVersion]:
        """Code that the program made or changed while it ran."""
        return self.rows(CodeVersion, "code", options)

    def consistency(
        self, function: Optional[Addresses] = None, **options: Any
    ) -> Rows[CheckedClaim]:
        """Whether it agrees with what Chernobog and IDA conclude about the program."""
        return self.rows(CheckedClaim, "consistency", {**options, "function": function})


# ---- Comparisons ----


class Comparison:
    """What differs between two recordings, or between two groups of them."""

    def __init__(self, recording: Recording, options: Dict[str, Any]):
        self.recording, self.options = recording, options

    def summary(self) -> Dict[str, Any]:
        """How many entries of each table differ, and how."""
        return without_rows(self.recording.ask("compare", **self.options))

    def coverage_summary(self) -> Dict[str, int]:
        """How many instructions ran equally often, only on one side, and so on."""
        return self.summary()["code"]

    def table(self, name: str, **options: Any) -> Rows[Difference]:
        limit, progress = options.pop("limit", None), options.pop("progress", None)
        merged = {**self.options, **options, "show": name}
        return Rows(self.recording, Difference, "compare", merged, limit, progress)

    def images(self, **options: Any) -> Rows[Difference]:
        return self.table("images", **options)

    def code(self, **options: Any) -> Rows[Difference]:
        return self.table("code", **options)

    def branches(self, **options: Any) -> Rows[Difference]:
        return self.table("branches", **options)

    def calls(self, **options: Any) -> Rows[Difference]:
        return self.table("calls", **options)

    def functions(self, **options: Any) -> Rows[Difference]:
        return self.table("functions", **options)

    def values(self, **options: Any) -> Rows[Difference]:
        return self.table("values", **options)

    def memory(self, **options: Any) -> Rows[Difference]:
        return self.table("memory", **options)

    def strings(self, **options: Any) -> Rows[Difference]:
        return self.table("strings", **options)

    def consensus(self, **options: Any) -> Rows[Difference]:
        return self.table("consensus", **options)

    def path(self, **options: Any) -> Rows[Difference]:
        """Where the two executions went different ways, in their order."""
        return self.table("path", **options)


# ---- The session ----


class TraceSession:
    """The recordings that are attached to one database."""

    def __init__(self, database: int):
        self.database = database

    @classmethod
    def current(cls) -> "TraceSession":
        """The session of the database that is open."""
        return cls(ida_ida.get_dbctx_id())

    def ask(self, name: str, /, *arguments: Any, **options: Any) -> Dict[str, Any]:
        """The answer of chernobog_trace_NAME."""
        # Another database has other recordings with the same numbers.
        if ida_ida.get_dbctx_id() != self.database:
            raise question.make_error("no-recording", "another database is open now")
        wanted = {}
        for option, value in options.items():
            if value is None:
                continue
            wanted[option] = prepare(value)
            # The plugin would take it for no condition, and answer about everything.
            if wanted[option] == [] and option != "tags":
                raise question.make_error("invalid", 'there is nothing in "%s"' % option)
        return question.ask(name, *arguments, **wanted)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, TraceSession) and self.database == other.database

    def __hash__(self) -> int:
        return hash(self.database)

    def recordings(self) -> List[Recording]:
        return [Recording(self, row["recording"]) for row in self.ask("list")["rows"]]

    @property
    def active(self) -> Optional[Recording]:
        """The recording that windows show, or None."""
        rows = self.ask("list")["rows"]
        return next((Recording(self, row["recording"]) for row in rows if row["active"]), None)

    def find(self, which: Any) -> List[Recording]:
        """Recordings by number, tag or name, or all of a list of these."""
        if isinstance(which, Recording):
            return [which]
        if not isinstance(which, (int, str)):
            found = [recording for entry in which for recording in self.find(entry)]
            return list(dict.fromkeys(found))
        rows = self.ask("list")["rows"]
        if isinstance(which, int):
            rows = [row for row in rows if row["recording"] == which]
        else:
            tagged = [row for row in rows if which in row["tags"]]
            rows = tagged or [row for row in rows if row["name"] == which]
            if not tagged and len(rows) > 1:
                raise question.make_error("invalid", "several recordings have the name %r" % which)
        if not rows:
            raise NoRecording("no-recording", "no recording has the number, tag or name %r" % which)
        return [Recording(self, row["recording"]) for row in rows]

    def recording(self, which: Any) -> Recording:
        """The recording with this number or name."""
        found = self.find(which)
        if len(found) != 1:
            raise question.make_error("invalid", "several recordings have the tag %r" % which)
        return found[0]

    def attach(
        self,
        path: Union[str, "os.PathLike[str]"],
        *,
        name: Optional[str] = None,
        tags: Optional[Iterable[str]] = None,
        temporary: bool = False,
        progress: Optional[ProgressCallback] = None,
    ) -> Recording:
        """Attaches a recording or an older trace, and waits until it is loaded.

        A file that is attached already is only loaded again if it has changed. The database
        does not remember one that is `temporary`.
        """
        full = os.path.abspath(os.fspath(path))
        answer = self.ask("import", full, temporary=temporary or None)
        recording = Recording(self, answer["recording"]).wait(progress)
        if name is not None or tags is not None:
            recording.describe(name=name, tags=None if tags is None else list(tags))
        return recording

    def coverage(
        self,
        recordings: Any = None,
        *,
        limit: Optional[int] = None,
        progress: Optional[ProgressCallback] = None,
        **options: Any,
    ) -> Coverage:
        """What several recordings executed, or all of them.

        `shared` is for code that all of them ran, and `without` leaves out what others ran.
        """
        if recordings is None:
            options["all_recordings"] = True
        else:
            options["recordings"] = self.find(recordings)
        if options.get("without") is not None:
            options["without"] = self.find(options["without"])
        # Number 0 is the active one, but these options name others.
        several = Recording(self, 0)
        return Coverage(several, ExecutedCode, "coverage", options, limit, progress)

    def compare(self, a: Any, b: Any, **options: Any) -> Comparison:
        """Compares recordings: a number, a name, a tag for a group, or a list of these."""
        first, *others = self.find(a)
        options["against"] = self.find(b)
        if others:
            options["with"] = others
        return Comparison(first, options)

    def priority(
        self,
        mode: Optional[str] = None,
        *,
        deterministic: Optional[bool] = None,
        function: Optional[Addresses] = None,
        limit: Optional[int] = None,
        progress: Optional[ProgressCallback] = None,
    ) -> Rows[SolverCheck]:
        """What the solver has examined, in its order. With a mode, it changes this order."""
        if mode is not None or deterministic is not None:
            self.ask("priority", mode=mode, deterministic=deterministic)
        return Rows(self, SolverCheck, "priority", {"function": function}, limit, progress)


__all__ = ["Comparison", "Recording", "State", "TraceCancelled", "TraceError", "TraceSession"]
