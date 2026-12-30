"""The memory at an event, byte by byte. Nothing here needs IDA or a window."""

import re

from .texts import number_text

# What is known about a byte. The instruction at the event has used it itself.
DIRECT = "direct"
# Restored from what happened before.
RESTORED = "restored"
# Only something that happened later tells it.
LATER = "later"
MISSING = "missing"

SOURCES = {
    "write": "written by %s",
    "read": "read by %s",
    "change": "stored from outside before %s",
    "contents": "recorded before %s",
    "later-read": "read later by %s",
    "later-contents": "recorded later, before %s",
}
REASONS = {
    "unseen": "the recording has nothing about it",
    "left-out": "instructions were left out before %s",
    "changed": "changed from outside before %s, but nobody knows to what",
    "no-page": "the recording does not tell where this page is",
    "device": "a device is there",
}


class Memory:
    """An answer about memory."""

    def __init__(self, answer):
        self.event = answer["event"]
        # What a program had mapped at the first byte.
        self.mapped = answer["mapped"]
        # Where numbers lead in the database, by their offsets, if that was asked.
        self.pointers = {
            pointer["offset"]: int(pointer["database_address"], 16)
            for pointer in answer.get("pointers", ())
        }
        # The parts, and for each byte the one that it is in.
        self.parts = answer["rows"]
        self.part_numbers = []
        self.data = []
        for number, part in enumerate(self.parts):
            self.part_numbers += [number] * part["size"]
            data = part["bytes"]
            self.data += [None] * part["size"] if data is None else bytes.fromhex(data)
        self.starts = {}
        for at, number in enumerate(self.part_numbers):
            self.starts.setdefault(number, at)

    def __len__(self):
        return len(self.data)

    def address(self, at, name="address"):
        """An address of a byte: one of the recording, of the database or a physical one."""
        number = self.part_numbers[at]
        first = self.parts[number].get(name)
        return None if first is None else int(first, 16) + at - self.starts[number]

    def state(self, at):
        part = self.parts[self.part_numbers[at]]
        if part["bytes"] is None:
            return MISSING
        if part["source"].startswith("later"):
            return LATER
        is_own = part["from"] == self.event and part["source"] in ("read", "write")
        return DIRECT if is_own else RESTORED

    def text(self, at):
        """What is known about a byte, for people."""
        part = self.parts[self.part_numbers[at]]
        if part["bytes"] is None:
            text = REASONS[part["missing"]]
        else:
            text = SOURCES[part["source"]]
        if "%s" in text:
            event = part["from"]
            text %= "the end" if event is None else "event %s" % number_text(event)
        if part["bytes"] is not None and not part["certain"]:
            text += "; something else can have changed it since"
        return text

    def compare(self, at, other):
        """Whether a byte is the same in other memory. None if that is not known."""
        known = at < len(other) and None not in (self.data[at], other.data[at])
        return self.data[at] == other.data[at] if known else None


def mapping_text(mapped):
    """What a program had mapped, and for how long."""
    access = "%s%s" % (mapped["access"], ", shared" if mapped["shared"] else "")
    parts = [mapped["name"] or "Memory without a name", access]
    parts.append("%s, %s bytes" % (mapped["address"], mapped["size"]))
    parts.append("mapped like this from event %s" % number_text(mapped["from"]))
    if mapped["until"] is not None:
        parts[-1] += " until event %s" % number_text(mapped["until"])
    return " · ".join(parts)


# ---- What somebody wants to see ----

REGISTER_PLACE = re.compile(r"([a-z][a-z0-9_]*)\s*(?:([+-])\s*(0x[0-9a-f]+|[0-9]+))?$", re.I)


class PlaceError(ValueError):
    """Why a text does not stand for memory."""


def read_register_place(text, values):
    """The address for "rsp" or "x0+0x10" at the event, or nothing if it is no register."""
    match = REGISTER_PLACE.match(text.strip())
    name = match.group(1).lower() if match else None
    if name not in values:
        return None
    if values[name] is None:
        raise PlaceError("the recording does not know %s here" % name)
    offset = int(match.group(3) or "0", 0)
    return (values[name] + (-offset if match.group(2) == "-" else offset)) % (1 << 64)


def read_number(text):
    try:
        number = int(text.strip(), 0)
    except ValueError:
        return None
    return number if 0 <= number < 1 << 64 else None


# Which memory an address belongs to.
AUTOMATIC, DATABASE, RECORDING, PHYSICAL = range(4)
OPTIONS = {DATABASE: "address", RECORDING: "recorded_address", PHYSICAL: "physical_address"}


def read_place(text, kind, values, find_address, is_mapped):
    """The kind of an address and the address itself.

    `find_address` finds names of the database, and `is_mapped` tells whether it has
    something at an address.
    """
    if kind in (AUTOMATIC, RECORDING):
        address = read_register_place(text, values)
        if address is not None:
            return RECORDING, address
    number = read_number(text)
    if kind in (RECORDING, PHYSICAL):
        if number is None:
            raise PlaceError("%s is not an address" % (text.strip() or "this"))
        return kind, number
    address = number
    if address is None:
        address = find_address(text)
        if address is None:
            raise PlaceError("%s is not an address" % (text.strip() or "this"))
    if kind == AUTOMATIC and number is not None and not is_mapped(number):
        return RECORDING, number
    return DATABASE, address
