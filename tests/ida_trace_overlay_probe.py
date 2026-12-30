"""Compare the colors in the windows of the graphical IDA with a recording.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, and whose code was executed partly. CHERNOBOG_VIEW_MODULE is the file of the
companion. With CHERNOBOG_VIEW_PICTURES, pictures of the windows are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_overlay_probe.py
"""

import collections
import os
import sys

import ida_bytes
import ida_funcs
import ida_gdl
import ida_graph
import ida_hexrays
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_name
import idautils
import idc
from PySide6 import QtGui, QtWidgets

# This file is run as a copy.
python = os.path.dirname(os.environ["CHERNOBOG_VIEW_MODULE"])
sys.path.append(os.path.join(os.path.dirname(python), "tests"))

from trace_view_tools import (
    place,
    recording,
    require,
    run_when_shown,
    take_picture,
    wait,
)

from chernobog_trace import TraceError, ask, places

DISASSEMBLY, PSEUDOCODE = ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE
FLAT, GRAPH = ida_kernwin.TCCRT_FLAT, ida_kernwin.TCCRT_GRAPH
# Colors of the user as red, green and blue.
OWN = (0x30, 0x60, 0x90)
OPACITY = 40
# The parts of the colors by which lines are found. They differ enough that smooth
# edges of text are not another line.
STEP, STEPS = 12, 21


def number_color(number):
    return tuple(STEP * (number // STEPS**part % STEPS) + 3 for part in range(3))


def color_number(color):
    if any(part % STEP != 3 for part in color):
        return -1
    return sum(part // STEP * STEPS**at for at, part in enumerate(color))


def qt(widget):
    return ida_kernwin.PluginForm.TWidgetToPySideWidget(widget)


def parse(color):
    return tuple(int(color[at : at + 2], 16) for at in (1, 3, 5))


def bgr(color):
    return color[2] << 16 | color[1] << 8 | color[0]


def over(color, below, opacity):
    return tuple(low + (high - low) * opacity / 100 for high, low in zip(color, below))


def is_near(one, other):
    return all(abs(first - second) <= 3 for first, second in zip(one, other))


class Picture:
    def __init__(self, widget):
        image = widget.grab().toImage().convertToFormat(QtGui.QImage.Format.Format_RGB32)
        self.width = image.width()
        self.words = memoryview(bytes(image.constBits())).cast("I")

    @staticmethod
    def parts(word):
        return word >> 16 & 255, word >> 8 & 255, word & 255

    def color(self, at):
        return self.parts(self.words[at])


class Measure(ida_kernwin.UI_Hooks):
    """Finds the pixels of each line by giving it a color of its own."""

    def __init__(self):
        super().__init__()
        self.kind = None
        self.lines = []

    def get_lines_rendering_info(self, out, widget, lines):
        if ida_kernwin.get_widget_type(widget) != self.kind:
            return
        self.lines = []
        for section in lines.sections_lines:
            for line in section:
                number = len(self.lines)
                entry = ida_kernwin.line_rendering_output_entry_t(line)
                entry.bg_color = 0xFF000000 | bgr(number_color(number))
                out.entries.push_back(entry)
                self.lines.append((self.position(line.at), line.is_default))

    def position(self, at):
        if self.kind == DISASSEMBLY:
            return at.toea()
        return ida_kernwin.place_t.as_simpleline_place_t(at).n

    def find(self, kind, widget):
        """For each line its position, whether it is the main one, and its empty pixels."""
        self.kind = kind
        refresh()
        picture = Picture(widget)
        self.kind = None
        refresh()
        rows = collections.defaultdict(lambda: collections.defaultdict(list))
        numbers = {word: color_number(picture.parts(word)) for word in set(picture.words)}
        for at, word in enumerate(picture.words):
            if numbers[word] >= 0:
                rows[numbers[word]][at // picture.width].append(at)
        found = []
        for number, (position, is_main) in enumerate(self.lines):
            most = max(map(len, rows[number].values()), default=0)
            pixels = [at for row in rows[number].values() if len(row) > most / 4 for at in row]
            # The line with the cursor is hidden below another color.
            if len(pixels) > 200:
                found.append((position, is_main, sorted(pixels)))
        return found


def refresh():
    ida_kernwin.request_refresh(
        ida_kernwin.IWID_DISASM | ida_kernwin.IWID_PSEUDOCODE | ida_kernwin.IWID_FUNCS
    )
    wait(400)


def describe_change(before, after, pixels, colors):
    """How a line was changed: by which color, and whether that is only a mark."""
    changed = [at for at in pixels if not is_near(before.color(at), after.color(at))]
    if not changed:
        return None
    for name, color in colors.items():
        for is_mark in (False, True):
            opacity = min(2 * OPACITY, 90) if is_mark else OPACITY
            fits = [
                at
                for at in changed
                if is_near(after.color(at), over(color, before.color(at), opacity))
            ]
            if len(fits) < 0.9 * len(changed):
                continue
            columns = [at % before.width for at in pixels]
            marked = [at % before.width for at in changed]
            if not is_mark and len(changed) > 0.9 * len(pixels):
                return name
            if is_mark and max(marked) - min(columns) < 40:
                return name + " mark"
    return "something else"


class Observations:
    """What the recording tells about addresses, found without the overlay."""

    def __init__(self):
        self.rows = {row["address"]: row for row in all_rows()}
        self.rows = {int(address, 16): row for address, row in self.rows.items()}

    def describe(self, first, end):
        found = [self.rows[at] for at in range(first, end) if at in self.rows]
        same = [row for row in found if row["matching"]]
        if not same:
            return "different" if found else None
        return "observed" if any(row["retired"] != 0 for row in same) else "attempted"


def all_rows():
    start = 0
    while start is not None:
        page = ask("coverage", 0, **{"from": start})
        yield from page["rows"]
        start = page["next"]


def expect_code(observations, address, is_main):
    if not is_main or not ida_bytes.is_mapped(address):
        return None
    end = ida_bytes.get_item_end(address)
    if address in observations.rows:
        return observations.describe(address, address + 1)
    if observations.describe(address, end):
        return "different"
    return "unobserved" if ida_bytes.is_code(ida_bytes.get_flags(address)) else None


def expect_statements(observations, cfunc):
    """For lines whose statement has instructions that no other one has."""
    boundaries = {}
    owners = collections.Counter()
    for statement, ranges in cfunc.get_boundaries().items():
        addresses = [at for part in ranges for at in range(part.start_ea, part.end_ea)]
        owners.update(set(addresses))
        try:
            boundaries[statement.obj_id] = addresses
        except ValueError:
            # The end of a function is an entry, but not a statement.
            continue
    expected = {}
    for number, line in enumerate(cfunc.get_pseudocode()):
        found = set()
        at = line.line.find("\x01\x28")
        while at >= 0:
            anchor = ida_hexrays.ctree_anchor_t()
            anchor.value = int(line.line[at + 2 : at + 18], 16)
            if anchor.is_valid_anchor() and anchor.is_citem_anchor():
                item = cfunc.treeitems[anchor.get_index()]
                if not item.is_expr() and item.op != ida_hexrays.cit_block:
                    found.add(item.obj_id)
            at = line.line.find("\x01\x28", at + 18)
        if not ida_lines.tag_remove(line.line).strip():
            expected[number] = None
        elif len(found) == 1:
            addresses = boundaries.get(found.pop(), [])
            if any(owners[address] == 1 for address in addresses):
                kinds = {observations.describe(address, address + 1) for address in addresses}
                expected[number] = next(
                    (kind for kind in ("observed", "attempted", "different") if kind in kinds),
                    "unobserved",
                )
    return expected


def compare(name, lines, before, after, expected, colors):
    """`expected` tells about a position, or raises a KeyError when it does not know."""
    kinds = collections.Counter()
    wrong = []
    for position, is_main, pixels in lines:
        try:
            wanted = expected(position, is_main)
        except KeyError:
            continue
        found = describe_change(before, after, pixels, colors)
        kinds[found] += 1
        if found != wanted:
            wrong.append("%#x: %s instead of %s" % (position, found, wanted))
            changed = [at for at in pixels if before.color(at) != after.color(at)]
            for title, points in (("line", pixels), ("changed", changed)):
                if points:
                    columns = [at % before.width for at in points]
                    rows = [at // before.width for at in points]
                    wrong[-1] += "\n  %s: %d pixels from %d,%d to %d,%d, first %s, was %s" % (
                        title,
                        len(points),
                        min(columns),
                        min(rows),
                        max(columns),
                        max(rows),
                        after.color(points[0]),
                        before.color(points[0]),
                    )
    print("[chernobog][trace-view] %s: %s" % (name, dict(kinds)))
    require(not wrong, "%s: %d lines are wrong:\n%s" % (name, len(wrong), "\n".join(wrong)))
    return kinds


def database_colors():
    colors = {address: idc.get_color(address, idc.CIC_ITEM) for address in idautils.Heads()}
    colors.update(
        (("function", address), ida_funcs.get_func(address).color)
        for address in idautils.Functions()
    )
    return {place: color for place, color in colors.items() if color != idc.DEFCOLOR}


def choose_function(observations):
    """One of which a good part was executed, and another part was not."""

    def rate(address):
        heads = [at for at in idautils.FuncItems(address)]
        seen = sum(at in observations.rows for at in heads)
        is_long = 25 < len(heads) < 150
        return is_long and min(seen, len(heads) - seen)

    return max(idautils.Functions(), key=rate)


def find_border(observations, function):
    """Where executed instructions are beside others."""
    heads = list(idautils.FuncItems(function))
    count = 16

    def rate(number):
        seen = sum(at in observations.rows for at in heads[number : number + count])
        return min(seen, count - seen)

    return heads[max(range(len(heads) - count), key=rate)]


def check_disassembly(measure, observations, colors, function, renderer):
    text = ida_kernwin.find_widget("IDA View-A")
    ida_kernwin.set_view_renderer_type(text, renderer)
    border = find_border(observations, function)
    ida_kernwin.jumpto(border)
    wait(700)
    if renderer == GRAPH:
        # A smaller graph has no text, and one color for each node.
        ida_kernwin.activate_widget(text, True)
        require(ida_kernwin.process_ui_action("GraphZoom100"), "the graph can have its real size")
        ida_kernwin.jumpto(border)
        wait(700)
    name = "graph" if renderer == GRAPH else "disassembly"
    ask("overlay", 0, off=True)
    lines = measure.find(DISASSEMBLY, qt(text))
    before = Picture(qt(text))
    # One line that is seen gets a color of the user, before and after the other ones.
    shown = [
        position
        for position, is_main, _pixels in lines
        if expect_code(observations, position, is_main) == "observed"
    ]
    require(len(shown) > 3, "too few executed instructions are visible in the " + name)
    idc.set_color(shown[2], idc.CIC_ITEM, bgr(OWN))
    refresh()
    colored = Picture(qt(text))
    ask("overlay", 0, coverage={}, colors="observed", opacity=OPACITY)
    wait(400)
    take_picture(qt(text), name)

    def expected(position, is_main):
        kind = expect_code(observations, position, is_main)
        return kind + " mark" if position == shown[2] and is_main else kind

    kinds = compare(name, lines, colored, Picture(qt(text)), expected, colors)
    require(kinds["observed"] and kinds["unobserved"], "the function has code of both kinds")
    if renderer == GRAPH:
        check_node(text, lines, colored, function, expected, colors, shown[0])
    idc.set_color(shown[2], idc.CIC_ITEM, idc.DEFCOLOR)
    ask("overlay", 0, off=True)
    wait(400)
    compare(name + " without coverage", lines, before, Picture(qt(text)), lambda *_: None, colors)


def check_node(text, lines, plain, function, expected, colors, address):
    """The user can give a color to a whole node, too."""
    nodes = ida_gdl.FlowChart(ida_funcs.get_func(function))
    node = next(block for block in nodes if block.start_ea <= address < block.end_ea)
    information = ida_graph.node_info_t()
    information.bg_color = bgr(OWN)
    ask("overlay", 0, off=True)
    ida_graph.set_node_info(function, node.id, information, ida_graph.NIF_BG_COLOR)
    refresh()
    colored = Picture(qt(text))
    ask("overlay", 0, coverage={}, colors="observed", opacity=OPACITY)
    wait(400)
    take_picture(qt(text), "graph-node")

    def inside(position, is_main):
        kind = expected(position, is_main)
        if kind and node.start_ea <= position < node.end_ea and "mark" not in kind:
            kind += " mark"
        return kind

    compare("graph with a colored node", lines, colored, Picture(qt(text)), inside, colors)
    ida_graph.clr_node_info(function, node.id, ida_graph.NIF_BG_COLOR)
    refresh()


def check_pseudocode(measure, observations, colors, function):
    ask("overlay", 0, off=True)
    border = find_border(observations, function)
    require(places.show_in_pseudocode(border, True), "the function can be decompiled")
    wait(700)
    view = ida_hexrays.get_widget_vdui(ida_kernwin.find_widget("Pseudocode-A"))
    widget = qt(view.ct)
    expected = expect_statements(observations, view.cfunc)
    lines = measure.find(PSEUDOCODE, widget)
    before = Picture(widget)
    ask("overlay", 0, coverage={}, colors="observed", opacity=OPACITY)
    wait(400)
    take_picture(widget, "pseudocode")

    def find(number, _is_main):
        return expected[number]

    kinds = compare("pseudocode", lines, before, Picture(widget), find, colors)
    require(kinds["observed"], "the function has executed statements")
    # Nothing is left of it when another window is wanted.
    ask("overlay", 0, views=["disassembly", "functions"])
    wait(400)
    compare("pseudocode without coverage", lines, before, Picture(widget), lambda *_: None, colors)
    ask("overlay", 0, views=["disassembly", "pseudocode", "functions"])


def check_functions(observations, colors, function):
    widget = ida_kernwin.find_widget("Functions") or ida_kernwin.find_widget("Functions window")
    require(widget is not None, "there is a window with functions")
    ida_kernwin.activate_widget(widget, True)
    wait(400)
    table = qt(widget)
    require(isinstance(table, QtWidgets.QAbstractItemView), "it is a list")
    base = table.palette().color(QtGui.QPalette.ColorRole.Base).name()
    ida_funcs.get_func(function).color = bgr(OWN)
    ida_funcs.update_func(ida_funcs.get_func(function))
    ask("overlay", 0, coverage={}, colors="observed", opacity=OPACITY, background=base)
    refresh()
    # The list can have folders.
    model, root = table.model(), table.rootIndex()
    rows = [model.index(row, 0, root) for row in range(model.rowCount(root))]
    own = next(index for index in rows if index.data() == ida_name.get_name(function))
    table.selectionModel().clear()
    table.scrollTo(own, QtWidgets.QAbstractItemView.ScrollHint.PositionAtCenter)
    wait(200)
    take_picture(table, "functions")
    shown = table.viewport().rect()
    picture = Picture(table.viewport())
    kinds = collections.Counter()
    for index in rows:
        area = table.visualRect(index)
        if not area.isValid() or area.top() < 0 or area.bottom() > shown.bottom():
            continue
        name = index.data()
        address = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
        # Functions of other modules have no code here that could run. IDA colors them.
        is_imported = idc.get_segm_attr(address, idc.SEGATTR_TYPE) == idc.SEG_XTRN
        if ida_funcs.get_func(address) is None or is_imported:
            continue
        found = {observations.describe(first, end) for first, end in idautils.Chunks(address)}
        wanted = next(
            (kind for kind in ("observed", "attempted", "different") if kind in found), "unobserved"
        )
        color = OWN if address == function else over(colors[wanted], parse(base), OPACITY)
        # The space between two lines of text has only the background.
        right = min(area.right(), shown.right()) - 2
        found = picture.color((area.top() + 1) * picture.width + right)
        require(
            is_near(found, color),
            "%s is %s instead of %s (%s)" % (name, found, color, wanted),
        )
        kinds["own" if address == function else wanted] += 1
    print("[chernobog][trace-view] functions: %s" % dict(kinds))
    require(kinds["observed"] and kinds["own"], "there are functions that were executed")
    ida_funcs.get_func(function).color = idc.DEFCOLOR
    ida_funcs.update_func(ida_funcs.get_func(function))


def check_scale(measure, observations):
    """Frequencies: the colors between the least and the greatest one."""
    text = ida_kernwin.find_widget("IDA View-A")
    ida_kernwin.set_view_renderer_type(text, FLAT)

    def rate(address):
        near = [observations.rows.get(address + offset) for offset in range(40)]
        return len({row["retired"] for row in near if row})

    ida_kernwin.activate_widget(text, True)
    ida_kernwin.jumpto(max(observations.rows, key=rate))
    ask("overlay", 0, off=True)
    wait(500)
    lines = measure.find(DISASSEMBLY, qt(text))
    before = Picture(qt(text))
    answer = ask(
        "overlay",
        0,
        coverage={},
        colors="frequency",
        palette=["#000000", "#0000ff"],
        opacity=OPACITY,
    )
    wait(400)
    take_picture(qt(text), "frequency")
    after = Picture(qt(text))
    highest = answer["scale"][-1]["value"]
    require(highest == max(row["retired"] for row in observations.rows.values()), "the scale")
    blues = {}
    for position, is_main, pixels in lines:
        row = observations.rows.get(position) if is_main else None
        if row and row["matching"] and row["retired"]:
            shown, plain = after.color(pixels[-1]), before.color(pixels[-1])
            blue = (shown[2] - plain[2] * (100 - OPACITY) / 100) / (OPACITY / 100)
            blues.setdefault(row["retired"], []).append(blue)
    last = -5
    for count in sorted(blues):
        require(max(blues[count]) - min(blues[count]) < 5, "lines that ran as often look the same")
        require(min(blues[count]) >= last - 5, "more executions are brighter")
        last = max(blues[count])
    print("[chernobog][trace-view] frequencies: %d of up to %d" % (len(blues), highest))
    require(len(blues) > 2, "too few different numbers are visible")


def main():
    if not ida_hexrays.init_hexrays_plugin():
        raise TraceError("missing", "there is no decompiler")
    os.makedirs(place, exist_ok=True)
    number = ask("import", recording, temporary=True)["recording"]
    if ask("status", number, wait=60000)["mapping"] == "ambiguous":
        ask("select", number, all_spaces=True)
    observations = Observations()
    function = choose_function(observations)
    print("[chernobog][trace-view] function", ida_name.get_name(function))
    colors = {name: parse(text) for name, text in ask("overlay")["meaning"].items()}
    plain = database_colors()
    measure = Measure()
    measure.hook()
    for renderer in (FLAT, GRAPH):
        check_disassembly(measure, observations, colors, function, renderer)
    check_pseudocode(measure, observations, colors, function)
    check_functions(observations, colors, function)
    check_scale(measure, observations)
    measure.unhook()
    kept = database_colors()
    require(kept == plain, "the database has other colors: %s, %s" % (plain, kept))
    ask("detach", number)
    require(ask("overlay")["problem"]["code"] == "no-recording", "nothing is left to show")


run_when_shown(main, "trace-overlay")
