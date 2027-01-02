"""How the database shows recorded code, and where."""

from contextlib import contextmanager

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_lines
import ida_name
import ida_segment
import ida_segregs
import ida_ua


def database_address(event, member="database_address"):
    """The address of an instruction in the database, or nothing."""
    return None if event[member] is None else int(event[member], 16)


# ---- Texts ----


def name_text(address):
    """A place in the database by the name of its function or data, or an empty text."""
    function = ida_funcs.get_func(address)
    start = function.start_ea if function else ida_bytes.get_item_head(address)
    name = ida_name.get_short_name(start)
    if not name:
        return ""
    return name if start == address else "%s+%#x" % (name, address - start)


def location_text(address):
    """A place in the database, such as "main+0x10" or ".bss:0x4010"."""
    name = name_text(address)
    segment = None if name else ida_segment.getseg(address)
    if not segment:
        return name
    return "%s:%#x" % (ida_segment.get_segm_name(segment), address)


def bytes_text(data):
    """Bytes in the order of their addresses, for data in hexadecimal digits."""
    return " ".join(data[at : at + 2] for at in range(0, len(data), 2))


def is_decoded_alike(address, size, mode):
    """Whether the database would decode an instruction as it ran."""
    if mode in ("a32", "thumb"):
        state = ida_segregs.get_sreg(address, ida_idp.str2reg("T"))
        if state not in (ida_idaapi.BADSEL, int(mode == "thumb")):
            return False
    return ida_ua.decode_insn(ida_ua.insn_t(), address) == size


def instruction_text(event):
    """The instruction as the database shows it if that is what ran, or its bytes."""
    if event["bytes"] is None:
        return ""
    address = database_address(event)
    size = len(event["bytes"]) // 2
    if event["code"] in ("same", "relocated") and is_decoded_alike(address, size, event["mode"]):
        flags = ida_lines.GENDSM_FORCE_CODE | ida_lines.GENDSM_REMOVE_TAGS
        text = ida_lines.generate_disasm_line(address, flags)
        if text:
            return text
    return bytes_text(event["bytes"])


def code_problem(event):
    """Why the database cannot tell what ran, or nothing."""
    if event["code"] != "different":
        return None
    return "The database has other bytes here: %s" % bytes_text(event["database_bytes"] or "")


# ---- Finding ----


def find_address(text):
    """The address that a name, a number or an expression stands for, or nothing."""
    address = ida_kernwin.str2ea(text.strip(), ida_kernwin.get_screen_ea())
    return None if address in (None, ida_idaapi.BADADDR) else address


def read_addresses(text):
    """Options of a filter for "main", "0x401000" or "0x401000:0x402000".

    Throws ValueError when the text does not stand for addresses.
    """
    first, colon, end = text.partition(":")
    addresses = [find_address(part) for part in ([first, end] if colon else [first])]
    if None in addresses:
        raise ValueError("%s is not an address" % (first if addresses[0] is None else end).strip())
    if colon and addresses[0] >= addresses[1]:
        raise ValueError("the end is not after the beginning")
    # Code from elsewhere has the addresses of the recording.
    is_known = ida_bytes.is_mapped(addresses[0])
    name = "address" if is_known else "recorded_address"
    return {name: ":".join("%#x" % address for address in addresses)}


def function_at(address):
    """The start of the function that contains an address, or nothing."""
    function = None if address is None else ida_funcs.get_func(address)
    return function.start_ea if function else None


def function_start(address):
    """The start of the function that contains an address, or the address itself."""
    function = function_at(address)
    return address if function is None else function


def function_range(address):
    """The addresses of the function that contains an address, or nothing."""
    function = ida_funcs.get_func(address)
    if not function:
        return None
    ranges = ida_funcs.func_tail_iterator_t(function)
    parts = []
    is_valid = ranges.main()
    while is_valid:
        part = ranges.chunk()
        parts.append("%#x:%#x" % (part.start_ea, part.end_ea))
        is_valid = ranges.next()
    return parts


def instruction_place(address):
    """A text and the options of a filter for one instruction."""
    return location_text(address) or "%#x" % address, {"address": address}


def function_place(address):
    """The same for the function that contains an address, or nothing."""
    ranges = function_range(address)
    return ranges and ("%s (function)" % location_text(function_at(address)), {"address": ranges})


def used_by(address):
    """A title and the options for texts that the function with an address used, or nothing."""
    start = function_at(address)
    return None if start is None else (location_text(start), {"function": "%#x" % start})


def item_range(address):
    """The addresses of the instruction or of the data at an address."""
    return "%#x:%#x" % (address, address + max(ida_bytes.get_item_size(address), 1))


def number_size(address):
    """The size of the data at an address when a number can have it, or nothing."""
    size = ida_bytes.get_item_size(address)
    is_number = ida_bytes.is_data(ida_bytes.get_flags(address)) and size in (1, 2, 4, 8)
    return size if is_number else None


def kept_in(address):
    """A title and the options for texts that the data at an address had."""
    return location_text(address) or "%#x" % address, {"memory": item_range(address)}


def versions_of(address):
    """A title and the options for every instruction that ran in the memory at an address."""
    title = "the code at %s" % (location_text(address) or "%#x" % address)
    return title, {"address": item_range(address)}


def typed_text(address):
    """What somebody can type for an address: its name if IDA finds it by that."""
    name = name_text(address)
    return name if name and find_address(name) == address else "%#x" % address


# ---- Showing ----

# Whether a window about recordings shows code now. This moves a cursor, but the windows only
# follow what the user does.
is_showing_code = False


@contextmanager
def showing_code():
    global is_showing_code
    before, is_showing_code = is_showing_code, True
    try:
        yield
    finally:
        is_showing_code = before


@showing_code()
def show_in_disassembly(address, takes_focus=False):
    flags = ida_kernwin.UIJMP_IDAVIEW
    if takes_focus:
        flags |= ida_kernwin.UIJMP_ACTIVATE
    return ida_kernwin.jumpto(address, -1, flags)


def pseudocode_position(function, address):
    """Column and line of what the decompiler made from an instruction, or nothing."""
    items = function.get_eamap()
    if address in items:
        found = items[address]
    else:
        # Only the statement is known.
        boundaries = function.get_boundaries()
        found = [item for item, area in boundaries.items() if area.contains(address)]
    for item in found:
        column, line = function.find_item_coords(item)
        if line >= 0:
            return column, line
    return None


def cursor_line(view):
    """The line with the cursor in a window with pseudocode."""
    place = ida_kernwin.get_custom_viewer_place(view.ct, False)[0]
    return ida_kernwin.place_t.as_simpleline_place_t(place).n


@showing_code()
def show_in_pseudocode(address, takes_focus=False):
    """Shows the line of the pseudocode to which an address belongs.

    Returns whether that was possible, and None when the decompiler is busy: IDA runs timers while
    it decompiles.
    """
    function = ida_funcs.get_func(address)
    if not ida_hexrays.init_hexrays_plugin() or not function:
        return False
    focused = ida_kernwin.get_current_widget()
    view = None
    # This tells about a failure without a dialog.
    failure = ida_hexrays.hexrays_failure_t()
    if ida_hexrays.decompile(address, failure):
        flags = ida_hexrays.OPF_REUSE | ida_hexrays.OPF_NO_WAIT
        view = ida_hexrays.open_pseudocode(address, flags)
        if not view:
            # It can need the decompiler again, and does not tell why it failed.
            ida_hexrays.decompile(address, failure)
    if not view:
        if failure.code != ida_hexrays.MERR_BUSY:
            return False
        # The decompiler would remember this answer, and give it to the user as well.
        ida_hexrays.mark_cfunc_dirty(function.start_ea)
        return None
    # A window that is open already can stay where it was.
    position = pseudocode_position(view.cfunc, address)
    if position and cursor_line(view) != position[1]:
        place = ida_kernwin.get_custom_viewer_place(view.ct, False)[0]
        place = place.makeplace(None, position[1], 0)
        # With a few lines above it.
        ida_kernwin.jumpto(view.ct, place, position[0], min(position[1], 8))
    if focused and not takes_focus:
        ida_kernwin.activate_widget(focused, True)
    return True
