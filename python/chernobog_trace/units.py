"""Bytes of a recording as numbers and text. Nothing here needs IDA or a window.

Bytes are in the order of their addresses. One that is not known is None, and what
contains it is shown as unknown.
"""

import struct

# What bytes can be, with a title and the possible sizes of one unit.
KINDS = (
    ("hex", "Hexadecimal", (1, 2, 4, 8)),
    ("signed", "Signed", (1, 2, 4, 8)),
    ("unsigned", "Unsigned", (1, 2, 4, 8)),
    ("float", "Floating point", (2, 4, 8)),
    ("pointer", "Addresses", (4, 8)),
    ("text", "Text", (1,)),
)
FLOATS = {2: "<e", 4: "<f", 8: "<d"}
# Digits with which every number of this size can be told from its neighbors.
FLOAT_DIGITS = {2: 5, 4: 9, 8: 17}


def bytes_of(value, size):
    """The bytes of a value of an answer, such as "0x????12", or of nothing."""
    if value is None:
        return [None] * size
    digits = value[2:].rjust(2 * size, "0")
    pairs = [digits[at : at + 2] for at in range(len(digits) - 2, -1, -2)][:size]
    return [None if "?" in pair else int(pair, 16) for pair in pairs]


def number_of(unit):
    """The unsigned number that these bytes are, or nothing if one is not known."""
    return None if None in unit else int.from_bytes(bytes(unit), "little")


def signed(number, size):
    return number - (1 << 8 * size) if number >> (8 * size - 1) else number


def float_text(number, size):
    """The shortest text that stands for these bits of a floating-point number."""
    data = number.to_bytes(size, "little")
    value = struct.unpack(FLOATS[size], data)[0]
    if value != value:
        return "nan"
    for digits in range(1, FLOAT_DIGITS[size]):
        text = "%.*g" % (digits, value)
        try:
            if struct.pack(FLOATS[size], float(text)) == data:
                return text
        except OverflowError:
            # Rounded up from the greatest numbers.
            continue
    return "%.*g" % (FLOAT_DIGITS[size], value)


def character(byte):
    """A byte in a column of characters."""
    if byte is None:
        return "?"
    return chr(byte) if 0x20 <= byte < 0x7F else "."


def unit_text(unit, kind):
    """What some bytes are together."""
    if kind == "text":
        return character(unit[0])
    if kind == "hex":
        return "".join("??" if byte is None else "%02x" % byte for byte in reversed(unit))
    number, size = number_of(unit), len(unit)
    if number is None:
        return "?"
    if kind == "pointer":
        return "%#x" % number
    if kind == "float":
        return float_text(number, size)
    return str(signed(number, size) if kind == "signed" else number)


def units_text(data, kind, size):
    """All units of some bytes, the first one first."""
    units = [data[at : at + size] for at in range(0, len(data) - size + 1, size)]
    return ", ".join(unit_text(unit, kind) for unit in units)


def text_at_start(data):
    """The text with which some bytes start, and its encoding, or nothing.

    It ends before a zero, or with the bytes that are known.
    """
    known = data.index(None) if None in data else len(data)
    data = bytes(data[:known])
    found = []
    for title, encoding, size in (("UTF-8", "utf-8", 1), ("UTF-16", "utf-16-le", 2)):
        units = [data[at : at + size] for at in range(0, len(data) - size + 1, size)]
        end = units.index(bytes(size)) if bytes(size) in units else len(units)
        part = b"".join(units[:end])
        # The last character can go on behind the bytes.
        text = ""
        for cut in range(4):
            try:
                text = part[: len(part) - cut].decode(encoding)
                break
            except UnicodeDecodeError:
                if end < len(units):
                    # It has an end, so nothing is missing.
                    break
        # Any two bytes can be a character of a large alphabet.
        is_wide_text = 2 * sum(letter < "\u2000" for letter in text) >= len(text)
        is_readable = all(letter.isprintable() or letter in "\t\r\n" for letter in text)
        if len(text) >= 4 and is_readable and (size == 1 or is_wide_text):
            found.append((text, title))
    # Wide characters look like single letters otherwise, with zeros behind them.
    return max(found, key=lambda pair: len(pair[0]), default=None)
