"""IDA companion: windows for the execution recordings that are attached to a database.

The windows are in the package `chernobog_trace`, which is beside this file.
"""

import weakref

import ida_idaapi
import ida_kernwin

MENU = "ChernobogMenu"
MANAGER_ACTION = "chernobog:traces"
TIMELINE_ACTION = "chernobog:timeline"
HERE_ACTION = "chernobog:timeline_here"
COVERAGE_ACTION = "chernobog:coverage"
COLORS_ACTION = "chernobog:coverage_colors"
# Windows that show code of the database.
CODE_WINDOWS = (ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE)


class Action(ida_kernwin.action_handler_t):
    """Calls a method of the module. IDA keeps the action, but must not keep the module."""

    def __init__(self, method, is_for_code=False):
        super().__init__()
        self.method = weakref.WeakMethod(method)
        self.is_for_code = is_for_code

    def activate(self, context):
        method = self.method()
        if method is None:
            return 0
        if self.is_for_code:
            method(context.cur_ea)
        else:
            method()
        return 1

    def update(self, context):
        if not self.is_for_code:
            return ida_kernwin.AST_ENABLE_ALWAYS
        if context.widget_type in CODE_WINDOWS:
            return ida_kernwin.AST_ENABLE_FOR_WIDGET
        return ida_kernwin.AST_DISABLE_FOR_WIDGET


class Menus(ida_kernwin.UI_Hooks):
    """Adds actions to the menus of windows that show code."""

    def finish_populating_widget_popup(self, widget, popup, _context=None):
        if ida_kernwin.get_widget_type(widget) in CODE_WINDOWS:
            for name in (HERE_ACTION, COLORS_ACTION):
                ida_kernwin.attach_action_to_popup(widget, popup, name, "Chernobog/")


class TraceModule(ida_idaapi.plugmod_t):
    """Belongs to one database."""

    def __init__(self):
        super().__init__()
        self.hub = None
        self.manager = None
        self.timeline = None
        self.coverage = None
        ida_kernwin.create_menu(MENU, "Chernobog", "Help")
        actions = (
            (
                MANAGER_ACTION,
                "Execution Traces",
                Action(self.open_manager),
                "Recordings of executions that belong to this database",
            ),
            (
                TIMELINE_ACTION,
                "Execution Timeline",
                Action(self.open_timeline),
                "What ran in the active recording, in its order",
            ),
            (
                HERE_ACTION,
                "Show recorded executions",
                Action(self.show_address, is_for_code=True),
                "All executions of this instruction in the active recording",
            ),
            (
                COVERAGE_ACTION,
                "Execution Coverage",
                Action(self.open_coverage),
                "Which code ran, and colors for it in the windows of IDA",
            ),
            (
                COLORS_ACTION,
                "Show or hide coverage colors",
                Action(self.switch_colors),
                "Color what ran in the active recording, or remove these colors",
            ),
        )
        self.actions = [
            name
            for name, title, handler, tip in actions
            if ida_kernwin.register_action(
                ida_kernwin.action_desc_t(name, title, handler, None, tip, -1)
            )
        ]
        for name in (MANAGER_ACTION, TIMELINE_ACTION, COVERAGE_ACTION, COLORS_ACTION):
            ida_kernwin.attach_action_to_menu("Chernobog/", name, ida_kernwin.SETMENU_APP)
        self.menus = Menus()
        self.menus.hook()

    def run(self, _argument):
        self.open_manager()
        return True

    # ---- Windows ----

    def find_hub(self):
        if self.hub is None:
            from chernobog_trace.widgets import Hub

            self.hub = Hub()
        return self.hub

    def open_manager(self):
        from chernobog_trace import manager

        if self.manager is None or self.manager.is_closed:
            show_timeline = weakref.WeakMethod(self.open_timeline)
            self.manager = manager.TraceManager(
                self.find_hub(), lambda number: show_timeline()(number)
            )
        self.manager.Show(manager.TITLE, options=ida_kernwin.PluginForm.WOPN_PERSIST)
        return self.manager

    def open_timeline(self, number=None):
        from chernobog_trace import coverage_view, timeline_view

        if self.timeline is None or self.timeline.is_closed:
            self.timeline = timeline_view.TimelineWindow(self.find_hub())
        self.timeline.open_below_code(timeline_view.TITLE, coverage_view.TITLE)
        if number is not None:
            self.timeline.show(number)
        return self.timeline

    def show_address(self, address):
        """Shows only the executions of one instruction."""
        from chernobog_trace.places import location_text

        window = self.open_timeline()
        text = location_text(address) or "%#x" % address
        window.show(place=(text, {"address": address}))

    def open_coverage(self):
        from chernobog_trace import coverage_view, timeline_view

        if self.coverage is None or self.coverage.is_closed:
            show_place = weakref.WeakMethod(self.show_place)
            self.coverage = coverage_view.CoverageWindow(
                self.find_hub(), lambda *arguments: show_place()(*arguments)
            )
        self.coverage.open_below_code(coverage_view.TITLE, timeline_view.TITLE)
        return self.coverage

    def show_place(self, number, name, options):
        """Shows only the executions of a place in a recording."""
        self.open_timeline().show(number, place=(name, options))

    def switch_colors(self):
        from chernobog_trace import TraceError, coverage_look

        if self.coverage is not None and not self.coverage.is_closed:
            self.coverage.colors_button.click()
            return
        try:
            coverage_look.switch_colors()
        except TraceError as error:
            ida_kernwin.warning("Chernobog: %s" % error)

    def __del__(self):
        self.menus.unhook()
        for window in (self.coverage, self.timeline, self.manager):
            if window is not None and not window.is_closed:
                window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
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
