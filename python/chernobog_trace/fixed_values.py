"""Inputs of functions with a value that the user has chosen, and how to choose one."""

from dataclasses import dataclass, field, replace

import ida_ida
import ida_idaapi
import ida_kernwin
import ida_name

from .symbolic import read_value, shorten
from .texts import count_text
from .widgets import add_action


@dataclass(frozen=True)
class Fixed:
    """An input: its name in the text, its place as options of a view, and its size."""

    name: str
    place: dict
    size: int
    # The value as the user has written it, and as an option.
    text: str = ""
    value: dict = field(default_factory=dict)

    @property
    def is_constant(self):
        return bool(self.place.get("always"))

    @property
    def key(self):
        """The same for a place whether its value can change or not."""
        return tuple(sorted((name, self.place[name]) for name in self.place if name != "always"))

    def describe(self):
        text = "%s = %s" % (self.name, self.text)
        return text + " all the time" if self.is_constant else text


def variable_input(variable):
    """The place of a parameter from the answer about a variable, or nothing for others."""
    if "input" not in variable:
        return None
    return Fixed(variable["variable"], variable["input"], variable["input"]["bytes"])


def data_inputs(name, address, size):
    """Data of the program, with a value at the start and with one all the time."""
    place = {"address": "%#x" % address, "bytes": size}
    return Fixed(name, place, size), Fixed(name, {**place, "always": True}, size)


def find_name(text):
    address = ida_name.get_name_ea(ida_idaapi.BADADDR, text)
    return None if address == ida_idaapi.BADADDR else address


class FixedValues:
    """What the user has chosen for each function.

    `change` is called with the values that a function shall have. They count after `keep`.
    """

    def __init__(self, change, show_problem):
        self.change = change
        self.show_problem = show_problem
        # For each start of a function, the inputs by their key.
        self.functions = {}

    def list(self, start):
        return list(self.functions.get(start, {}).values())

    def options(self, start):
        """Options for the view of a function."""
        values = self.list(start)
        return {"fixed": [{**each.place, **each.value} for each in values]} if values else {}

    def keep(self, start, values):
        self.functions[start] = {each.key: each for each in values}

    def ask(self, start, wanted):
        """Asks for the value of an input, and uses it instead of one that it had before."""
        when = "all the time" if wanted.is_constant else "at the start"
        prompt = "%s %s (%s)" % (wanted.name, when, count_text(wanted.size, "byte"))
        before = self.functions.get(start, {}).get(wanted.key, wanted)
        text = (ida_kernwin.ask_str(before.text, 0, prompt) or "").strip()
        if not text:
            return
        address_size = 8 if ida_ida.inf_is_64bit() else 4
        try:
            value = read_value(text, wanted.size, address_size, find_name)
        except ValueError as problem:
            self.show_problem(str(problem))
            return
        values = {each.key: each for each in self.list(start)}
        values[wanted.key] = replace(wanted, text=text, value=value)
        self.change(start, list(values.values()))

    def add_choice(self, menu, start, wanted, when=""):
        add_action(
            menu,
            shorten("Fix the value of %s%s…" % (wanted.name, when)),
            lambda: self.ask(start, wanted),
        )

    def add_list(self, menu, start):
        """Entries that change and remove what was chosen for a function."""
        values = self.list(start)
        for each in values:
            text = shorten("Change %s…" % each.describe())
            add_action(menu, text, lambda each=each: self.ask(start, each))
        menu.addSeparator()
        for each in values:
            rest = [other for other in values if other is not each]
            text = shorten("Let %s have any value" % each.name)
            add_action(menu, text, lambda rest=rest: self.change(start, rest))
        if len(values) > 1:
            add_action(menu, "Let all of them have any value", lambda: self.change(start, []))
