"""Rows of answers as Python objects, for scripts.

Addresses, sizes and values are numbers, and `data` is bytes. What a recording does not have is
None. `address` is where the database has something, and `recorded_address` where the recording
has it. `row` of each object is the row as the plugin sent it, with everything else that is
known.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, Optional, Tuple, Type, TypeVar

Kind = TypeVar("Kind", bound="Row")


# ---- Members ----


def to_number(text: Any) -> Optional[int]:
    """A number from a text such as "0x40", or None if some of its digits are not known."""
    if isinstance(text, str):
        return None if "?" in text else int(text, 0)
    return text


def to_bytes(text: Optional[str]) -> Optional[bytes]:
    return None if text is None or "?" in text else bytes.fromhex(text)


class Member:
    """A member of a row that the plugin sends as `name`."""

    def __init__(self, name: str, convert: Optional[Callable[[Any], Any]] = None):
        self.name, self.convert = name, convert

    def __get__(self, owner: Any, kind: Any = None) -> Any:
        if owner is None:
            return self
        value = owner.row.get(self.name)
        return value if value is None or self.convert is None else self.convert(value)


# They return Any, so that a class can tell the type of each member.
def _plain(name: str) -> Any:
    return Member(name)


def _number(name: str) -> Any:
    return Member(name, to_number)


def _bytes(name: str) -> Any:
    return Member(name, to_bytes)


class Row:
    """A row of an answer. Two of them are equal when everything in them is."""

    def __init__(self, recording: Any, row: Dict[str, Any]):
        self.recording, self.row = recording, row

    @classmethod
    def members(cls) -> Tuple[str, ...]:
        """The names of the typed members."""
        found: Dict[str, None] = {}
        for kind in reversed(cls.__mro__):
            for name, value in vars(kind).items():
                if isinstance(value, Member):
                    found[name] = None
        return tuple(found)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Row) and type(self) is type(other) and self.row == other.row

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        parts = []
        for name in self.members():
            value = getattr(self, name)
            if value is not None:
                # Addresses and values come as hexadecimal texts.
                sent = self.row[getattr(type(self), name).name]
                is_hexadecimal = isinstance(value, int) and isinstance(sent, str)
                parts.append("%s=%s" % (name, "%#x" % value if is_hexadecimal else repr(value)))
        return "%s(%s)" % (type(self).__name__, ", ".join(parts))


def make_rows(kind: Type[Kind], recording: Any, rows: Iterable[Dict[str, Any]]) -> Tuple[Kind, ...]:
    return tuple(kind(recording, row) for row in rows)


# ---- What a recording contains ----


class Module(Row):
    """An image while it was loaded at one address."""

    number: int = _plain("module")
    path: str = _plain("path")
    base: int = _number("base")
    size: int = _number("size")
    preferred_base: int = _number("preferred")
    is_program: bool = _plain("program")
    format: Optional[str] = _plain("format")
    identity: Optional[str] = _plain("identity")
    digest: Optional[str] = _plain("digest")
    lane: int = _plain("lane")
    space: Optional[int] = _plain("space")
    process: Optional[int] = _plain("process")
    first: Optional[int] = _plain("first")
    last: Optional[int] = _plain("last")


class Context(Row):
    """A thread, or a CPU of a machine."""

    context: Optional[int] = _plain("context")
    name: str = _plain("name")
    lane: int = _plain("lane")
    process: Optional[int] = _plain("process")
    instructions: int = _plain("instructions")
    first: Optional[int] = _plain("first")
    last: Optional[int] = _plain("last")
    end: Optional[str] = _plain("end")
    status: Optional[int] = _plain("status")


class Space(Row):
    """An address space: a program that a process ran, or a translation table of a machine."""

    number: int = _plain("space")
    lane: int = _plain("lane")
    process: Optional[int] = _plain("process")
    path: Optional[str] = _plain("path")
    root: Optional[int] = _number("root")
    instructions: int = _plain("instructions")
    first: Optional[int] = _plain("first")
    last: Optional[int] = _plain("last")
    end: Optional[str] = _plain("end")
    status: Optional[int] = _plain("status")


class Window(Row):
    """A part of an execution that was recorded without a break."""

    window: int = _plain("window")
    lane: int = _plain("lane")
    instructions: int = _plain("instructions")
    first: Optional[int] = _plain("first")
    last: Optional[int] = _plain("last")


# ---- Events ----


class Access(Row):
    """Memory that an instruction read or wrote."""

    kind: str = _plain("kind")
    recorded_address: int = _number("address")
    size: int = _plain("size")
    value: Optional[int] = _number("value")


class Event(Row):
    """An executed instruction."""

    sequence: int = _plain("event")
    address: Optional[int] = _number("database_address")
    recorded_address: int = _number("address")
    module: Optional[int] = _plain("module")
    offset: Optional[int] = _number("offset")
    data: Optional[bytes] = _bytes("bytes")
    # Whether the database has this code: same, relocated, different or unknown.
    code: Optional[str] = _plain("code")
    flow: str = _plain("flow")
    target: Optional[int] = _number("database_target")
    recorded_target: Optional[int] = _number("target")
    is_taken: Optional[bool] = _plain("taken")
    outcome: Optional[str] = _plain("outcome")
    is_after_gap: bool = _plain("after_gap")
    lane: int = _plain("lane")
    process: Optional[int] = _plain("process")
    context: Optional[int] = _plain("context")
    window: Optional[int] = _plain("window")

    @property
    def changes(self) -> Dict[str, Optional[int]]:
        """The registers that changed, with their new values."""
        return {name: to_number(value) for name, value in self.row["registers"].items()}

    @property
    def accesses(self) -> Tuple[Access, ...]:
        return make_rows(Access, self.recording, self.row["accesses"])

    def state(self) -> Any:
        """Registers and memory at this event."""
        return self.recording.state_at(self.sequence)


# ---- Coverage ----


class ExecutedCode(Row):
    """An address at which something ran, or an offset with the option `module`."""

    address: Optional[int] = _number("address")
    offset: Optional[int] = _number("offset")
    size: Optional[int] = _plain("size")
    executions: int = _plain("executions")
    retired: int = _plain("retired")
    first: Optional[int] = _plain("first")
    code: Optional[str] = _plain("code")


class ExecutedRange(Row):
    """Code that ran without a gap in it. `end` does not belong to it."""

    begin: Optional[int] = _number("begin")
    end: Optional[int] = _number("end")
    begin_offset: Optional[int] = _number("begin_offset")
    end_offset: Optional[int] = _number("end_offset")
    instructions: int = _plain("instructions")
    executions: int = _plain("executions")
    retired: int = _plain("retired")


class ExecutedFunction(Row):
    """How much of a function ran."""

    address: int = _number("address")
    size: int = _plain("size")
    covered: int = _plain("covered")
    addresses: int = _plain("addresses")
    different: int = _plain("different")
    entries: int = _plain("entries")
    executions: int = _plain("executions")
    retired: int = _plain("retired")


# ---- Values and memory ----


class ValueCount(Row):
    """A value, and how often a place had it."""

    value: int = _number("value")
    count: int = _plain("count")
    percent: float = _plain("percent")
    first: int = _plain("first")
    # Where the database has something at this value.
    address: Optional[int] = _number("database_address")


class ValueAt(Row):
    """What a place had at one event: `state` is known, unknown or absent."""

    event: int = _plain("event")
    place: int = _plain("place")
    state: str = _plain("state")
    value: Optional[int] = _number("value")
    address: Optional[int] = _number("database_address")


class MemoryRun(Row):
    """Bytes of memory about which the same is known."""

    recorded_address: int = _number("address")
    address: Optional[int] = _number("database_address")
    size: int = _plain("size")
    data: Optional[bytes] = _bytes("bytes")
    source: Optional[str] = _plain("source")
    missing: Optional[str] = _plain("missing")
    since: Optional[int] = _plain("from")
    is_certain: bool = _plain("certain")


class MemoryUse(Row):
    """What used some memory: a read, a write, another change, or a gap."""

    event: int = _plain("event")
    kind: str = _plain("kind")
    context: Optional[int] = _plain("context")
    # Of the instruction.
    address: Optional[int] = _number("database_address")
    recorded_address: Optional[int] = _number("instruction")
    memory: Optional[int] = _number("address")
    size: Optional[int] = _plain("size")
    data: Optional[bytes] = _bytes("bytes")


# ---- Calls, texts, allocations, code ----


class Invocation(Row):
    """A function from its call until execution came back behind it."""

    number: int = _plain("invocation")
    caller: Optional[int] = _plain("caller")
    depth: int = _plain("depth")
    address: Optional[int] = _number("database_address")
    recorded_address: Optional[int] = _number("address")
    site: Optional[int] = _number("database_site")
    recorded_site: Optional[int] = _number("site")
    is_indirect: Optional[bool] = _plain("indirect")
    kind: str = _plain("kind")
    end: str = _plain("end")
    is_certain: bool = _plain("certain")
    call: Optional[int] = _plain("call")
    first: Optional[int] = _plain("first")
    last: Optional[int] = _plain("last")
    next: Optional[int] = _plain("next")
    instructions: int = _plain("instructions")
    own_instructions: int = _plain("own")
    calls: int = _plain("calls")
    lane: int = _plain("lane")
    context: Optional[int] = _plain("context")

    def callees(self, **options: Any) -> Any:
        """What it called, in this order."""
        return self.recording.calls(by=self.number, **options)


class CallCount(Row):
    """How often an instruction called a function."""

    count: int = _plain("count")
    address: Optional[int] = _number("database_address")
    recorded_address: Optional[int] = _number("address")
    site: Optional[int] = _number("database_site")
    recorded_site: Optional[int] = _number("site")
    # Where the function began that made these calls.
    caller: Optional[int] = _number("database_origin")
    is_indirect: bool = _plain("indirect")
    first: int = _plain("first")
    last: int = _plain("last")


class FunctionCalls(Row):
    """How often a function called another one, from all of its instructions."""

    count: int = _plain("count")
    caller: Optional[int] = _number("database_caller")
    recorded_caller: Optional[int] = _number("caller")
    address: Optional[int] = _number("database_address")
    recorded_address: Optional[int] = _number("address")
    sites: int = _plain("sites")
    indirect: int = _plain("indirect")
    first: int = _plain("first")
    last: int = _plain("last")


class Text(Row):
    """A text in memory that instructions used."""

    text: str = _plain("text")
    encoding: str = _plain("encoding")
    recorded_address: int = _number("address")
    address: Optional[int] = _number("database_address")
    size: int = _plain("size")
    is_complete: bool = _plain("complete")
    event: int = _plain("event")
    first: int = _plain("first")
    last: int = _plain("last")
    is_read: bool = _plain("read")
    is_written: bool = _plain("written")
    site: Optional[int] = _number("database_site")
    recorded_site: Optional[int] = _number("site")
    invocation: Optional[int] = _plain("invocation")


class Allocation(Row):
    """Memory that a program got from a function such as malloc."""

    recorded_address: int = _number("address")
    size: Optional[int] = _plain("size")
    state: str = _plain("state")
    since: Optional[int] = _plain("from")
    until: Optional[int] = _plain("until")
    function: Optional[str] = _plain("function")
    call: Optional[int] = _plain("call")
    site: Optional[int] = _number("database_site")
    recorded_site: Optional[int] = _number("site")
    lane: int = _plain("lane")
    context: Optional[int] = _plain("context")


class CodeVersion(Row):
    """Code that was at an address for some time."""

    address: Optional[int] = _number("database_address")
    recorded_address: int = _number("address")
    data: Optional[bytes] = _bytes("bytes")
    versions: int = _plain("versions")
    executions: int = _plain("executions")
    first: int = _plain("first")
    last: int = _plain("last")
    # What wrote it, and the last event that did.
    written_by: Optional[str] = _plain("written_by")
    written: Optional[int] = _plain("written")
    site: Optional[int] = _number("database_site")
    code: Optional[str] = _plain("code")


# ---- Conclusions, and the order of the solver ----


class CheckedClaim(Row):
    """A conclusion about the program, and what a recording has to say about it."""

    kind: str = _plain("kind")
    address: Optional[int] = _number("database_address")
    says: str = _plain("says")
    basis: str = _plain("basis")
    source: str = _plain("source")
    result: str = _plain("result")
    standing: str = _plain("standing")
    reason: Optional[str] = _plain("reason")
    agreeing: int = _plain("agreeing")
    disagreeing: int = _plain("disagreeing")
    unknown: int = _plain("unknown")
    event: Optional[int] = _plain("event")
    observed: Optional[str] = _plain("observed")


class SolverCheck(Row):
    """An expression that the solver has examined, and why it had its place in the order."""

    function: int = _number("function")
    order: int = _plain("order")
    address: int = _number("database_address")
    reason: str = _plain("reason")
    event: Optional[int] = _plain("event")
    says: Optional[str] = _plain("says")
    result: str = _plain("result")
    times: int = _plain("times")
    microseconds: int = _plain("elapsed_us")


# ---- Comparisons ----


class Difference(Row):
    """Something that both sides of a comparison are asked about."""

    change: Optional[str] = _plain("change")
    is_certain: Optional[bool] = _plain("certain")
    # The number of the image, and the name of its file.
    image: Optional[int] = _plain("image")
    name: Optional[str] = _plain("name")
    offset: Optional[int] = _number("offset")
    address: Optional[int] = _number("database_address")

    def side(self, name: str) -> Dict[str, Any]:
        start = name + "_"
        return {
            key[len(start) :]: value for key, value in self.row.items() if key.startswith(start)
        }

    @property
    def a(self) -> Dict[str, Any]:
        """What the row has about side A: `a_executions` is `executions` here."""
        return self.side("a")

    @property
    def b(self) -> Dict[str, Any]:
        return self.side("b")
