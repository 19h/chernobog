"""What the menus of the disassembly and the pseudocode do with the code under the cursor."""

import json
import os

import ida_bytes
import ida_hexrays
import ida_idaapi
import ida_kernwin

from .places import function_at, function_start, kept_in, location_text, used_by, versions_of
from .question import TraceError, ask
from .state_window import current_state
from .texts import sentence
from .widgets import copy_text

# What a recording can lack, and what it is for people.
CAPABILITIES = {
    "registers": "registers",
    "reads": "reads of memory",
    "writes": "writes to memory",
    "transitions": "order of the instructions of a thread",
}


def explain(text):
    """Tells why something is not possible."""
    ida_kernwin.warning("Chernobog: %s" % sentence(text.rstrip(".")))


class Spot:
    """What the cursor of a window with code is on."""

    def __init__(self, context):
        self.address = context.cur_ea
        # The instruction to which it belongs, and the start of the function, or nothing.
        self.code = None
        self.function = None
        # The name of a variable of the decompiler, and of a register.
        self.variable = None
        self.register = None
        # The address of data.
        self.data = None
        if context.widget_type == ida_kernwin.BWN_PSEUDOCODE:
            self.read_pseudocode(ida_hexrays.get_widget_vdui(context.widget))
        else:
            self.read_disassembly(context.widget)

    def read_pseudocode(self, view):
        if view is None:
            return
        self.function = view.cfunc.entry_ea
        has_item = view.get_current_item(ida_hexrays.USE_KEYBOARD)
        item = view.item
        if self.address == ida_idaapi.BADADDR:
            # IDA only knows the address after the user has moved the cursor.
            is_code = has_item and item.citype == ida_hexrays.VDI_EXPR
            self.address = address_around(view.cfunc, item.it) if is_code else self.function
        self.code = self.address
        if not has_item:
            return
        if item.citype == ida_hexrays.VDI_LVAR:
            self.variable = item.get_lvar().name
        elif item.citype == ida_hexrays.VDI_EXPR and item.it.is_expr():
            expression = item.e
            if expression.op == ida_hexrays.cot_var:
                self.variable = view.cfunc.get_lvars()[expression.v.idx].name
            elif expression.op == ida_hexrays.cot_obj:
                self.data = data_at(expression.obj_ea)
        # The name of data or of another function stands for that.
        address = item.get_ea()
        if address != ida_idaapi.BADADDR:
            self.address = address

    def read_disassembly(self, widget):
        highlight = ida_kernwin.get_highlight(widget)
        if highlight and highlight[1] & ida_kernwin.HIF_REGISTER:
            self.register = highlight[0].lower()
        self.data = data_at(self.address)
        if self.data is None and self.address != ida_idaapi.BADADDR:
            self.code = self.address
            self.function = function_at(self.address)

    def key(self):
        """Everything that decides what windows show for it."""
        return (
            self.address,
            self.code,
            self.function,
            self.variable,
            self.register,
            self.data,
        )


def address_around(function, item):
    """The address of an item of the decompiler, or of the next one around it that has one."""
    while item is not None and item.ea == ida_idaapi.BADADDR:
        item = function.body.find_parent_of(item)
    return function.entry_ea if item is None else item.ea


def absence_text(address):
    """What to tell when an instruction did not run."""
    place = location_text(address) or "%#x" % address
    return "this did not run in the used part of the recording: %s" % place


def data_at(address):
    """The address itself unless it has code."""
    if address == ida_idaapi.BADADDR or ida_bytes.is_code(ida_bytes.get_flags(address)):
        return None
    return address


def find_execution(number, address, options):
    """The first event for some options at an address, or the reason why there is none."""
    for option in options:
        rows = ask("events", number, address=address, limit=1, **option)["rows"]
        if rows:
            return rows[0]
    raise TraceError("absent", absence_text(address))


class CodeActions:
    """`windows` opens the windows, and `hub` knows the recordings and the current event."""

    def __init__(self, hub, windows):
        self.hub = hub
        self.windows = windows

    def run(self, method, context):
        """Does something, or tells why it is not possible."""
        try:
            getattr(self, method)(Spot(context))
        except TraceError as error:
            explain(str(error))

    # ---- Finding ----

    def require(self, *capabilities):
        """The number of the recording and its status, if it has all of this."""
        number, status, _ = current_state(self.hub)
        available = status["details"]["available"]
        missing = [CAPABILITIES[name] for name in capabilities if name not in available]
        if missing:
            raise TraceError(
                "unavailable",
                "the recording has no %s. The profiles standard and full of rax record them"
                % " and no ".join(missing),
            )
        return number, status

    def choose_nearest(self, address):
        """Makes the execution of an instruction from the current event on the current event.

        If there is none, it is the last one before.
        """
        number, _, current = current_state(self.hub)
        around = ({"from": current["event"]}, {"before": current["event"]})
        event = find_execution(number, address, around)
        self.hub.choose_event(number, event["event"])
        return number, event

    # ---- Actions ----

    def show_executions(self, spot):
        self.windows.show_address(spot.address)

    def show_values(self, spot):
        """The values of a variable, of a register, or of what the instruction uses."""
        self.require("registers")
        if spot.variable:
            self.windows.show_variable(spot.address, spot.variable)
        else:
            place = {"address": "%#x" % spot.address}
            self.windows.show_values(place, spot.register or "", spot.address)

    def show_targets(self, spot):
        number, _ = self.require()
        find_execution(number, spot.address, ({},))
        self.windows.show_values({"address": "%#x" % spot.address}, "next", spot.address)

    def show_registers(self, spot):
        self.require("registers")
        self.choose_nearest(spot.address)
        self.windows.open_registers()

    def show_memory(self, spot):
        """What data had at the current event, or what the instruction uses."""
        self.require("reads", "writes")
        if spot.data is not None:
            self.windows.show_data(spot.data)
            return
        self.choose_nearest(spot.address)
        self.windows.show_memory(spot.register or "")

    def show_callers(self, spot):
        self.require("transitions")
        self.windows.show_callers(function_start(spot.address))

    def show_strings(self, spot):
        """The texts that data had, or those that a function used."""
        self.require("reads", "writes")
        if spot.data is not None:
            self.windows.show_strings(*kept_in(spot.data))
            return
        self.require("transitions")
        used = used_by(spot.address)
        if not used:
            raise TraceError("unmapped", "there is no function here")
        self.windows.show_strings(*used)

    def show_code(self, spot):
        """Every instruction that ran in the memory of what the cursor is on."""
        self.require()
        self.windows.show_code(*versions_of(spot.address))

    def show_differences(self, spot):
        self.require()
        self.windows.show_differences(spot.address)

    def show_symbolic(self, spot):
        """This needs no recording."""
        if function_at(spot.address) is None:
            raise TraceError("unmapped", "there is no function here")
        self.windows.show_symbolic(spot.address)

    def go_to_first(self, spot):
        self.go_to_end(spot, {"from": 0})

    def go_to_last(self, spot):
        _, status = self.require()
        self.go_to_end(spot, {"before": status["details"]["instructions"]})

    def go_to_end(self, spot, option):
        number, _ = self.require()
        event = find_execution(number, spot.address, (option,))
        self.hub.choose_event(number, event["event"])
        self.windows.open_timeline()

    def edit_bookmark(self, _spot):
        self.require()
        self.windows.open_timeline().edit_bookmark()

    def copy_observation(self, spot):
        """Copies everything about the nearest execution as JSON."""
        number, status, current = current_state(self.hub)
        around = ({"from": current["event"]}, {"before": current["event"]})
        event = find_execution(number, spot.address, around)
        # The whole path would tell others where somebody keeps files.
        name = os.path.basename(status["path"])
        observation = {"recording": name, "instruction": event, "registers": None}
        if "registers" in status["details"]["available"]:
            answer = ask("registers", number, event=event["event"])
            observation["registers"] = answer["rows"]
        copy_text(json.dumps(observation, indent=2, ensure_ascii=False))
