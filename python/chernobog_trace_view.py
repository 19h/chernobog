"""IDA companion: windows for the execution recordings that are attached to a database.

The windows are in the package `chernobog_trace`, which is beside this file.
"""

import weakref

import ida_idaapi
import ida_kernwin

MENU = "ChernobogMenu"
PATH = "Chernobog/"
NOTES_PATH = "Chernobog/Notes in the pseudocode/"
MANAGER_ACTION = "chernobog:traces"
TIMELINE_ACTION = "chernobog:timeline"
REGISTERS_ACTION = "chernobog:registers"
MEMORY_ACTION = "chernobog:memory"
VALUES_ACTION = "chernobog:values"
CALLS_ACTION = "chernobog:calls"
STRINGS_ACTION = "chernobog:strings"
CODE_ACTION = "chernobog:code"
COVERAGE_ACTION = "chernobog:coverage"
COMPARE_ACTION = "chernobog:compare"
SYMBOLIC_ACTION = "chernobog:symbolic"
COLORS_ACTION = "chernobog:coverage_colors"
# Windows, and what is done for all of them, with their titles and hints.
WINDOWS = (
    (
        MANAGER_ACTION,
        "open_manager",
        "Execution Traces",
        "Recordings of executions that belong to this database",
    ),
    (
        TIMELINE_ACTION,
        "open_timeline",
        "Execution Timeline",
        "What ran in the active recording, in its order",
    ),
    (
        REGISTERS_ACTION,
        "open_registers",
        "Execution Registers",
        "The registers before and after an event of the recording",
    ),
    (
        MEMORY_ACTION,
        "open_memory",
        "Execution Memory",
        "The memory before and after an event of the recording",
    ),
    (
        VALUES_ACTION,
        "open_values",
        "Observed Values",
        "Which values registers, memory and variables had",
    ),
    (
        CALLS_ACTION,
        "open_calls",
        "Execution Calls",
        "What called what in the recording, with arguments and results",
    ),
    (
        STRINGS_ACTION,
        "open_strings",
        "Runtime Strings",
        "The texts in memory that the recorded program used",
    ),
    (
        CODE_ACTION,
        "open_code",
        "Changed Code",
        "Code that the recorded program made or changed while it ran",
    ),
    (
        COVERAGE_ACTION,
        "open_coverage",
        "Execution Coverage",
        "Which code ran, and colors for it in the windows of IDA",
    ),
    (
        COMPARE_ACTION,
        "open_comparison",
        "Compare Recordings",
        "What differs between two recordings, or two groups of them",
    ),
    (
        SYMBOLIC_ACTION,
        "open_symbolic",
        "Z3 Pseudocode",
        "What a function does for every input, and what of it was recorded",
    ),
    (
        COLORS_ACTION,
        "switch_colors",
        "Show or hide coverage colors",
        "Color what ran in the active recording, or remove these colors",
    ),
)
HERE_ACTION = "chernobog:timeline_here"
VALUES_HERE_ACTION = "chernobog:values_here"
TARGETS_HERE_ACTION = "chernobog:targets_here"
REGISTERS_HERE_ACTION = "chernobog:registers_here"
MEMORY_HERE_ACTION = "chernobog:memory_here"
CALLERS_HERE_ACTION = "chernobog:callers_here"
STRINGS_HERE_ACTION = "chernobog:strings_here"
CODE_HERE_ACTION = "chernobog:code_here"
COMPARE_HERE_ACTION = "chernobog:compare_here"
SYMBOLIC_HERE_ACTION = "chernobog:symbolic_here"
FIRST_ACTION = "chernobog:first_here"
LAST_ACTION = "chernobog:last_here"
BOOKMARK_ACTION = "chernobog:bookmark"
COPY_ACTION = "chernobog:copy_here"
# What can be done with the code under the cursor, by methods of `actions.CodeActions`.
HERE = (
    (
        HERE_ACTION,
        "show_executions",
        "Show recorded executions",
        "All executions of this instruction in the active recording",
    ),
    (
        VALUES_HERE_ACTION,
        "show_values",
        "Show observed values",
        "The values of this variable or register, or of this instruction",
    ),
    (
        TARGETS_HERE_ACTION,
        "show_targets",
        "Show recorded destinations",
        "Where this instruction went, and how often",
    ),
    (
        REGISTERS_HERE_ACTION,
        "show_registers",
        "Show recorded registers",
        "The registers when this instruction runs next",
    ),
    (
        MEMORY_HERE_ACTION,
        "show_memory",
        "Show recorded memory",
        "What this data had, or what this instruction uses when it runs next",
    ),
    (
        CALLERS_HERE_ACTION,
        "show_callers",
        "Show recorded callers",
        "Who called this function, what it called, and how often",
    ),
    (
        STRINGS_HERE_ACTION,
        "show_strings",
        "Show runtime strings",
        "The texts that this function used, or those that this data had",
    ),
    (
        CODE_HERE_ACTION,
        "show_code",
        "Show recorded code versions",
        "Which instructions ran at this address, and what wrote them",
    ),
    (
        COMPARE_HERE_ACTION,
        "show_differences",
        "Compare recordings",
        "What differs between two recordings in this function",
    ),
    (
        SYMBOLIC_HERE_ACTION,
        "show_symbolic",
        "Show Z3 pseudocode",
        "What this function does for every input, and what of it was recorded",
    ),
    (FIRST_ACTION, "go_to_first", "Go to the first execution", "The first event at this address"),
    (LAST_ACTION, "go_to_last", "Go to the last execution", "The last event at this address"),
    (
        BOOKMARK_ACTION,
        "edit_bookmark",
        "Bookmark the current event…",
        "Name the event that the windows about the recording show",
    ),
    (
        COPY_ACTION,
        "copy_observation",
        "Copy the observation as JSON",
        "What the recording has about this instruction when it runs next",
    ),
)
FOLLOW_ACTION = "chernobog:follow_cursor"
# Actions for how the pseudocode shows a recording begin like this.
NOTES_ACTION = "chernobog:notes_"
# Windows that show code of the database.
CODE_WINDOWS = (ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE)


class Action(ida_kernwin.action_handler_t):
    """Calls a method of the module. IDA keeps the action, but must not keep the module.

    `argument` is an additional one. An action for code also gets the context.
    """

    def __init__(self, method, argument=None, is_for_code=False):
        super().__init__()
        self.method = weakref.WeakMethod(method)
        self.arguments = () if argument is None else (argument,)
        self.is_for_code = is_for_code

    def activate(self, context):
        method = self.method()
        if method is None:
            return 0
        method(*self.arguments, *((context,) if self.is_for_code else ()))
        return 1

    def update(self, context):
        if not self.is_for_code:
            return ida_kernwin.AST_ENABLE_ALWAYS
        if context.widget_type in CODE_WINDOWS:
            return ida_kernwin.AST_ENABLE_FOR_WIDGET
        return ida_kernwin.AST_DISABLE_FOR_WIDGET


class Menus(ida_kernwin.UI_Hooks):
    """Adds actions to the menus of windows that show code."""

    def __init__(self, module):
        super().__init__()
        self.module = weakref.ref(module)

    def finish_populating_widget_popup(self, widget, popup, _context=None):
        kind = ida_kernwin.get_widget_type(widget)
        module = self.module()
        if kind not in CODE_WINDOWS or module is None:
            return
        for name, *_ in HERE:
            ida_kernwin.attach_action_to_popup(widget, popup, name, PATH)
        for name in (FOLLOW_ACTION, COLORS_ACTION):
            ida_kernwin.attach_action_to_popup(widget, popup, name, PATH)
        if kind == ida_kernwin.BWN_PSEUDOCODE:
            module.check_notes()
            for name in module.note_actions:
                ida_kernwin.attach_action_to_popup(widget, popup, name, NOTES_PATH)


class TraceModule(ida_idaapi.plugmod_t):
    """Belongs to one database."""

    def __init__(self):
        super().__init__()
        self.hub = None
        self.manager = None
        self.timeline = None
        self.registers = None
        self.memory = None
        self.values = None
        self.calls = None
        self.strings = None
        self.code = None
        self.graph = None
        self.coverage = None
        self.comparison = None
        self.symbolic = None
        self.notes = None
        self.follower = None
        self.actions = []
        self.note_actions = []
        ida_kernwin.create_menu(MENU, "Chernobog", "Help")
        for name, method, title, tip in WINDOWS:
            self.add_action(name, title, Action(getattr(self, method)), tip, PATH)
        for name, method, title, tip in HERE:
            self.add_action(name, title, Action(self.run_here, method, is_for_code=True), tip)
        self.add_following()
        self.add_notes()
        self.menus = Menus(self)
        self.menus.hook()

    def add_action(self, name, title, handler, tip, path=None, flags=0):
        description = ida_kernwin.action_desc_t(name, title, handler, None, tip, -1, flags)
        if ida_kernwin.register_action(description):
            self.actions.append(name)
        if path:
            ida_kernwin.attach_action_to_menu(path, name, ida_kernwin.SETMENU_APP)

    def run(self, _argument):
        self.open_manager()
        return True

    # ---- Windows ----

    def find_hub(self):
        if self.hub is None:
            from chernobog_trace.follower import Follower
            from chernobog_trace.widgets import Hub

            self.hub = Hub()
            self.hub.event_chosen.connect(self.find_notes().follow_soon)
            self.follower = Follower(self.hub, weakref.proxy(self))
        return self.hub

    def open_windows(self):
        """The windows that can show what a cursor is on now."""
        windows = (self.timeline, self.registers, self.memory, self.values, self.calls)
        others = (self.strings, self.code, self.coverage, self.comparison, self.symbolic)
        return [window for window in (*windows, *others) if window and not window.is_closed]

    def open_manager(self):
        from chernobog_trace import manager

        if self.manager is None or self.manager.is_closed:
            self.manager = manager.TraceManager(self.find_hub(), weakref.proxy(self))
        self.manager.Show(manager.TITLE, options=ida_kernwin.PluginForm.WOPN_PERSIST)
        return self.manager

    def open_timeline(self, number=None):
        from chernobog_trace import coverage_view, timeline_view

        if self.timeline is None or self.timeline.is_closed:
            self.timeline = timeline_view.TimelineWindow(self.find_hub())
        self.timeline.open_near_code(timeline_view.TITLE, [coverage_view.TITLE])
        if number is not None:
            self.timeline.show(number)
        return self.timeline

    def show_address(self, address):
        """Shows only the executions of one instruction."""
        from chernobog_trace.places import instruction_place

        self.open_timeline().show(place=instruction_place(address))

    def open_coverage(self):
        from chernobog_trace import coverage_view, timeline_view

        if self.coverage is None or self.coverage.is_closed:
            show_place = weakref.WeakMethod(self.show_place)
            self.coverage = coverage_view.CoverageWindow(
                self.find_hub(), lambda *arguments: show_place()(*arguments)
            )
        self.coverage.open_near_code(coverage_view.TITLE, [timeline_view.TITLE])
        return self.coverage

    def show_place(self, number, name, options):
        """Shows only the executions of a place in a recording."""
        self.open_timeline().show(number, place=(name, options))

    def show_event(self, number, event):
        """Shows an event of any recording in all windows, the timeline among them."""
        is_open = self.timeline is not None and not self.timeline.is_closed
        window = self.open_timeline()
        if is_open:
            self.hub.choose_event(number, event)
        else:
            window.show(number, event)

    def open_comparison(self):
        from chernobog_trace import comparison_view, coverage_view

        if self.comparison is None or self.comparison.is_closed:
            self.comparison = comparison_view.CompareWindow(self.find_hub(), weakref.proxy(self))
        self.comparison.open_near_code(comparison_view.TITLE, [coverage_view.TITLE])
        return self.comparison

    def compare(self, number):
        """Compares the active recording with another one."""
        window = self.open_comparison()
        active = self.hub.active()
        if number not in (None, active):
            window.choose((active, number))

    def compare_call(self, side, number, invocation):
        """Makes an invocation of a recording side "a" or "b" of the comparison."""
        self.open_comparison().choose_call(side, number, invocation)

    def show_differences(self, address):
        """Shows what differs in the function with this address."""
        from chernobog_trace.places import function_start, typed_text

        self.open_comparison().show_place(typed_text(function_start(address)))

    def open_state(self, window):
        """Shows a window about the current event beside the code."""
        from chernobog_trace import (
            calls_view,
            code_view,
            memory_view,
            register_view,
            strings_view,
            values_view,
        )

        modules = (register_view, memory_view, values_view, calls_view, strings_view, code_view)
        window.open_near_code(window.title, [module.TITLE for module in modules], is_below=False)
        return window

    def open_registers(self):
        from chernobog_trace.register_view import RegisterWindow

        if self.registers is None or self.registers.is_closed:
            self.registers = RegisterWindow(self.find_hub(), weakref.proxy(self))
        return self.open_state(self.registers)

    def open_memory(self):
        from chernobog_trace.memory_view import MemoryWindow

        if self.memory is None or self.memory.is_closed:
            self.memory = MemoryWindow(self.find_hub())
        return self.open_state(self.memory)

    def show_memory(self, text, is_recorded=False):
        """Shows the memory that a text stands for, or what the current instruction uses."""
        from chernobog_trace.memory import AUTOMATIC, RECORDING

        self.open_memory().show(text, RECORDING if is_recorded else AUTOMATIC)

    def show_data(self, address):
        """Shows the memory of data of the database."""
        self.open_memory().show_data(address)

    def open_values(self):
        from chernobog_trace.values_view import ValuesWindow

        if self.values is None or self.values.is_closed:
            self.values = ValuesWindow(self.find_hub(), weakref.proxy(self))
        return self.open_state(self.values)

    def show_values(self, place, what, function=None):
        """Shows the values that something had at an instruction.

        `place` has its "address" in the database, or its "recorded_address".
        """
        self.open_values().show_place(place, what, function)

    def show_values_at(self, title, places, function):
        """Shows the values of something that gets them at several instructions.

        Each place has the "address" of an instruction, and "of" for what has the value there.
        """
        self.open_values().show_places_of(title, places, function)

    def show_variable(self, address, name):
        """Shows the values of a variable of the function with this address."""
        self.open_values().show_variable(address, name)

    def open_calls(self):
        from chernobog_trace.calls_view import CallsWindow

        if self.calls is None or self.calls.is_closed:
            self.calls = CallsWindow(self.find_hub(), weakref.proxy(self))
        return self.open_state(self.calls)

    def show_callers(self, address):
        """Shows who called the function with this address, and what it called."""
        self.open_calls().show_function(address)

    def show_call_graph(self, address):
        """Shows the recorded calls around a function as a graph."""
        from chernobog_trace.call_graph import CallGraphWindow

        window = self.open_calls()
        graph = window.attempt(lambda: CallGraphWindow(window.number, address))
        if graph and graph.show():
            # IDA does not keep it.
            self.graph = graph

    def open_strings(self):
        from chernobog_trace.strings_view import StringsWindow

        if self.strings is None or self.strings.is_closed:
            self.strings = StringsWindow(self.find_hub(), weakref.proxy(self))
        return self.open_state(self.strings)

    def show_strings(self, title, options):
        """Shows only the texts that some options let through."""
        self.open_strings().show_only(title, options)

    def open_code(self):
        from chernobog_trace.code_view import CodeWindow

        if self.code is None or self.code.is_closed:
            self.code = CodeWindow(self.find_hub(), weakref.proxy(self))
        return self.open_state(self.code)

    def show_code(self, title, options):
        """Shows every instruction that some options let through, and what wrote it."""
        self.open_code().show_only(title, options)

    def open_symbolic(self):
        from chernobog_trace.symbolic_view import SymbolicWindow

        if self.symbolic is None or self.symbolic.is_closed:
            self.symbolic = SymbolicWindow(self.find_hub(), weakref.proxy(self))
        self.symbolic.open_near_code(self.symbolic.title, [], is_below=False)
        return self.symbolic

    def show_symbolic(self, address):
        """Shows what the function with this address does for every input."""
        self.open_symbolic().show_function(address)

    def switch_colors(self):
        from chernobog_trace import TraceError, coverage_look

        if self.coverage is not None and not self.coverage.is_closed:
            self.coverage.colors_button.click()
            return
        try:
            coverage_look.switch_colors()
        except TraceError as error:
            ida_kernwin.warning("Chernobog: %s" % error)

    def run_here(self, method, context):
        """Does something with the code under the cursor."""
        from chernobog_trace.actions import CodeActions

        CodeActions(self.find_hub(), self).run(method, context)

    # ---- Following the cursor ----

    def add_following(self):
        from chernobog_trace.follower import read_choice

        tip = "Let the windows about recordings show what the cursor in code is on"
        handler, flags = Action(self.switch_following), ida_kernwin.ADF_CHECKABLE
        self.add_action(FOLLOW_ACTION, "Follow the cursor", handler, tip, PATH, flags)
        self.check_following(read_choice())

    def switch_following(self):
        hub = self.find_hub()
        hub.switch_following(not hub.follows_cursor)

    def check_following(self, is_wanted):
        ida_kernwin.update_action_checked(FOLLOW_ACTION, is_wanted)

    # ---- Notes ----

    def add_notes(self):
        """Adds a menu with the modes of the notes in the pseudocode."""
        from chernobog_trace.note_modes import MODES

        for mode, title, tip in MODES:
            name = NOTES_ACTION + mode
            handler = Action(self.choose_notes, mode)
            flags = ida_kernwin.ADF_CHECKABLE
            self.add_action(name, title, handler, tip, NOTES_PATH, flags)
            self.note_actions.append(name)
        self.check_notes("off")

    def find_notes(self):
        if self.notes is None:
            from chernobog_trace.note_modes import Notes

            self.notes = Notes(weakref.proxy(self))
        return self.notes

    def choose_notes(self, mode):
        self.find_notes().choose(mode)
        self.check_notes()

    def follow_sides(self):
        """Tells the notes that the comparison is about something else."""
        self.find_notes().follow_sides()

    def check_notes(self, mode=None):
        """Marks the mode that is used."""
        mode = mode or self.find_notes().mode()
        for name in self.note_actions:
            ida_kernwin.update_action_checked(name, name == NOTES_ACTION + mode)

    def __del__(self):
        self.menus.unhook()
        if self.follower is not None:
            self.follower.close()
        windows = (self.coverage, self.comparison, self.timeline, self.registers, self.memory)
        others = (self.values, self.calls, self.strings, self.code, self.symbolic, self.manager)
        for window in (*windows, *others):
            if window is not None and not window.is_closed:
                window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
        if self.graph is not None:
            self.graph.Close()
        for name in self.actions:
            ida_kernwin.unregister_action(name)
        if self.actions:
            ida_kernwin.delete_menu(MENU)


class TracePlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_HIDE
    comment = "Execution recordings of this database"
    help = "Import recordings, and choose what belongs to this database"
    wanted_name = "Chernobog execution traces"
    wanted_hotkey = ""

    def init(self):
        return TraceModule() if ida_kernwin.is_idaq() else None


def PLUGIN_ENTRY():
    return TracePlugin()
