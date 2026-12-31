"""Use the windows about calls and texts in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, and at best also in another one that CHERNOBOG_TRACE_OTHER names.
CHERNOBOG_VIEW_MODULE is the file of the companion. With CHERNOBOG_VIEW_PICTURES,
pictures of the windows are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_calls_probe.py
"""

import json
import os
import random
import sys
import time

import ida_bytes
import ida_hexrays
import ida_kernwin
from PySide6 import QtCore, QtWidgets

# This file is run as a copy.
python = os.path.dirname(os.environ["CHERNOBOG_VIEW_MODULE"])
sys.path.append(os.path.join(os.path.dirname(python), "tests"))

from trace_view_tools import (
    check_apart,
    check_beside_code,
    check_buttons,
    recording,
    require,
    run_when_shown,
    take_picture,
    view,
    wait_until,
)

import chernobog_evidence
from chernobog_trace import actions, ask, call_graph, calls, places, strings
from chernobog_trace.widgets import ROLE, items_of


def say(text):
    print("[chernobog][trace-calls] " + text)


def clipboard():
    return QtWidgets.QApplication.clipboard().text()


def show(module, window, event):
    """Chooses an event, and waits until a window shows it."""
    module.hub.choose_event(module.hub.active(), event)
    wait_until(lambda: window.event and window.event["event"] == event, "event %d" % event)


def data_of(item):
    return item.data(0, ROLE)


def children(item):
    return [item.child(index) for index in range(item.childCount())]


def press(menu, text):
    found = [action for action in menu.actions() if action.text() == text]
    require(found, "the menu has %s: %s" % (text, [action.text() for action in menu.actions()]))
    require(found[0].isEnabled(), "%s can be used" % text)
    found[0].trigger()


def numbers(rows):
    return [row["invocation"] for row in rows]


def scope():
    return ask("status", 0)["scope"]


# ---- Calls ----


def check_callers(module, window, events):
    """The callers of random events, the innermost one first."""
    window.tabs.setCurrentIndex(0)
    deepest = []
    for event in events:
        show(module, window, event)
        rows = ask("calls", 0, at=event, values=True)["rows"]
        items = items_of(window.callers)
        require([data_of(item) for item in items] == rows, "the callers of event %d" % event)
        for item, row in zip(items, rows):
            require(item.text(0) and item.text(4) == calls.interval_text(row), "the texts")
            is_doubtful = bool(calls.doubt_text(row))
            require(item.font(6).italic() == is_doubtful, "what is not certain can be seen")
            require(bool(item.toolTip(0)) == is_doubtful, "and tells why")
        require(window.selected()["invocation"] == rows[0]["invocation"], "the innermost one")
        require("Invocation" in window.details.text(), "its details")
        if len(rows) > len(deepest):
            deepest = rows
    show(module, window, next(row["last"] for row in deepest if row["last"] is not None))
    take_picture(window.parent, "callers")
    return deepest


def check_tree(module, window):
    window.show_tree(None)
    wait_until(lambda: window.items, "the tree: " + window.message.text())
    rows = ask("calls", 0, limit=200, values=True)["rows"]
    top = window.tree.invisibleRootItem()
    shown = [data_of(item) for item in children(top)]
    require([row for row in shown if "invocation" in row] == rows, "what has no caller")

    # Down to the current event, even below calls of which not all are listed.
    window.reveal()
    chain = numbers(ask("calls", 0, at=window.event["event"])["rows"])
    require(window.message.text() == "", window.message.text())
    require(window.selected()["invocation"] == chain[0], "the invocation of this event")
    bold = {number for number, item in window.items.items() if item.font(0).bold()}
    require(bold == set(chain) & set(window.items), "the invocations around it are bold")
    take_picture(window.parent, "tree")

    # The calls of listed ones and of those that they called, as the plugin tells them.
    window.show_tree(None)
    wait_until(lambda: set(numbers(rows)) <= set(window.items), "the whole tree")
    checked, waiting = 0, list(window.items)
    for number in waiting:
        item = window.items[number]
        row = data_of(item)
        if not row["calls"]:
            continue
        if checked == 30:
            break
        checked += 1
        item.setExpanded(True)
        below = [data_of(child) for child in children(item)]
        wanted = ask("calls", 0, by=number, limit=200, values=True)
        require([row for row in below if "invocation" in row] == wanted["rows"], "its calls")
        waiting += [found for found in numbers(wanted["rows"]) if found not in waiting]
        require(("position" in below[-1]) == (wanted["next"] is not None), "whether there are more")
        if wanted["next"] is None:
            continue
        window.open_item(item.child(item.childCount() - 1))
        below = [data_of(child) for child in children(item)]
        listed = [row["invocation"] for row in below if "invocation" in row]
        require(len(listed) == min(row["calls"], 400), "more of them")
        require(listed == sorted(set(listed)), "each of them once")
    require(checked, "no invocation called anything")
    return checked


def check_scope(module, window, deepest):
    """All windows show only what ran in one invocation."""
    row = next(row for row in deepest if row["first"] is not None and row["instructions"] > 1)
    everything = ask("events", 0, count=True)["count"]
    window.tabs.setCurrentIndex(0)
    show(module, window, row["first"])
    item = next(
        item
        for item in items_of(window.callers)
        if data_of(item)["invocation"] == row["invocation"]
    )
    window.callers.setCurrentItem(item)
    require(window.restricts.isEnabled(), "it can be used alone")
    window.restricts.click()
    wait_until(lambda: window.scope, "the scope")
    require(scope() == calls.scope_of(row), "the scope: %s" % scope())
    count = ask("events", 0, count=True)["count"]
    # The same thread can have run a handler in between, which belongs to it.
    require(row["instructions"] <= count < everything, "only its instructions: %d" % count)
    require("only" in window.used.text() and window.widens.isEnabled(), window.used.text())
    window.tabs.setCurrentIndex(1)
    wait_until(lambda: window.items, "the tree of it")
    first = window.tree.topLevelItem(0)
    require(data_of(first)["invocation"] == row["invocation"], "the tree begins with it")
    take_picture(window.parent, "scope")
    window.widens.click()
    wait_until(lambda: not window.scope, "no scope")
    require(not scope() and ask("events", 0, count=True)["count"] == everything, "everything again")
    return count


def check_functions(module, window):
    """Who called functions, and what they called."""
    answer = ask("calls", 0, count=True, functions=True, limit=20000)
    require(answer["next"] is None, "all calls")
    rows = answer["rows"]
    called = [row for row in rows if row["database_address"] and row["database_caller"]]
    require(called, "the program called its own functions")
    page = window.functions
    for row in called[:3] + called[-3:]:
        address = int(row["database_address"], 16)
        page.owner.show_function(address)
        wait_until(lambda: page.loaded and page.loaded[0] == address, "a function")  # noqa: B023
        listed = [data_of(item)["row"] for item in items_of(page.callers)]
        wanted = [other for other in rows if other["database_address"] == row["database_address"]]
        require(sum(row["count"] for row in listed) == sum(row["count"] for row in wanted), "calls")
        require(row in listed, "the caller")
        for table in (page.callers, page.callees):
            for item in items_of(table)[:5]:
                if not data_of(item)["sites"]:
                    continue
                item.setExpanded(True)
                sites = [data_of(child)["row"] for child in children(item)]
                total = data_of(item)["row"]
                require(sum(site["count"] for site in sites) == total["count"], "all places")
                require(len(sites) == total["sites"], "%d places: %s" % (len(sites), total))
    page.owner.show_function(int(called[0]["database_address"], 16))
    page.callers.topLevelItem(0).setExpanded(True)
    take_picture(window.parent, "function")
    item = page.callers.topLevelItem(0)
    page.callers.setCurrentItem(item)
    press(page.make_menu(item), "Go to the last call")
    wait_until(lambda: window.event["event"] == data_of(item)["row"]["last"], "the last call")
    page.name.setText("no such function")
    page.show_typed()
    require("no such function" in window.message.text(), window.message.text())
    page.name.setText(places.location_text(int(called[0]["database_caller"], 16)))
    page.show_typed()
    require(page.function == int(called[0]["database_caller"], 16), "a function by its name")
    page.follows.click()
    return int(called[0]["database_caller"], 16)


def check_graph(module, function):
    module.show_call_graph(function)
    graph = module.graph
    require(graph and ida_kernwin.find_widget(call_graph.TITLE), "the graph")
    widget = ida_kernwin.PluginForm.FormToPyQtWidget(ida_kernwin.find_widget(call_graph.TITLE))
    wait_until(lambda: widget.isVisible() and graph.Count(), "its functions")
    require(graph[0] == ("database", function), "the function in its center")
    require(graph.Count() == len(graph.graph.nodes) > 1, "all of them")
    for number in range(graph.Count()):
        text = graph.OnGetText(number)
        text = text if isinstance(text, str) else text[0]
        require(graph.names[graph[number]] in text and graph.OnHint(number), "a text")
    for ends, edges in graph.edges.items():
        require(
            graph.OnEdgeHint(*ends).startswith("{:,} call".format(sum(e.count for e in edges))), ""
        )
    take_picture(widget, "graph")
    neighbor = next((node for node in graph if node[0] == "database" and node[1] != function), None)
    if neighbor:
        graph.OnDblClick(graph.numbers[neighbor])
        require(ida_kernwin.get_screen_ea() == neighbor[1], "the disassembly of a function")
    return graph.Count()


def check_call_menu(module, window, deepest):
    row = next(row for row in deepest if row["call"] is not None and row["first"] is not None)
    window.tabs.setCurrentIndex(0)
    for text, name in (("Go to the call", "call"), ("Go to the first instruction", "first")):
        show(module, window, row["first"])
        for item in items_of(window.callers):
            if data_of(item)["invocation"] == row["invocation"]:
                window.callers.setCurrentItem(item)
        press(window.make_menu(window.selected()), text)
        wait_until(lambda: window.event["event"] == row[name], text)  # noqa: B023
    show(module, window, row["first"])
    press(window.make_menu(window.selected()), "Copy as JSON")
    require(json.loads(clipboard()) == window.selected(), "the copy")
    chosen = window.selected()["invocation"]
    press(window.make_menu(window.selected()), "Show what it called")
    require(window.root == chosen, "the tree of it")
    window.resets.click()
    require(window.root is None, "the whole tree")


def check_values(module, function):
    """The history of a value by call, and only that of one call."""
    window = module.open_values()
    module.show_values({"address": "%#x" % function}, "next", function)
    wait_until(lambda: window.answer, "values: " + window.message.text())
    first = ask("events", 0, address="%#x" % function, limit=1)["rows"][0]["event"]
    show(module, window, first)
    window.tabs.setCurrentWidget(window.history_page)
    window.by_call.setChecked(True)
    tops = items_of(window.history)
    rows = [data_of(child)["row"] for top in tops for child in children(top)]
    require(rows and all("invocation" in row for row in rows), "the observations")
    groups = [{data_of(child)["row"]["invocation"] for child in children(top)} for top in tops]
    require(all(len(group) == 1 for group in groups), "a group has one call")
    require(len(set.union(*groups)) == len(groups), "a call has one group")
    take_picture(window.parent, "values-by-call")
    index = window.scopes.findData("invocation")
    window.scopes.setCurrentIndex(index)
    window.scopes.activated.emit(index)
    row = ask("calls", 0, at=first)["rows"][0]
    require(window.options == calls.scope_of(row), "only this call: %s" % window.options)
    options = dict(window.options, address="%#x" % function)
    counts = [window.answer[name] for name in ("known", "unknown", "absent", "different")]
    require(sum(counts) == ask("events", 0, count=True, **options)["count"], "its observations")
    window.scopes.setCurrentIndex(0)
    window.scopes.activated.emit(0)
    window.by_call.setChecked(False)


# ---- Texts ----


def listed(window):
    return [data_of(item) for item in items_of(window.table)]


def check_strings(module, window):
    wait_until(lambda: window.loaded, "the texts: " + window.message.text())
    answer = ask("strings", 0, limit=500)
    require(listed(window) == answer["rows"] and answer["rows"], "all texts")
    require("{:,} text".format(answer["count"]) in window.state.text(), window.state.text())
    for item in items_of(window.table):
        row = data_of(item)
        is_marked = not row["complete"] or row["cut"]
        require(item.font(0).italic() == is_marked, "an incomplete text is marked")
        require(item.text(0).endswith(" …") == is_marked, item.text(0))
        require(bool(item.toolTip(0)) == is_marked, "and tells why")
    take_picture(window.parent, "strings")
    if answer["next"] is not None:
        window.more.click()
        rows = listed(window)
        require(len(rows) == min(answer["count"], 1000), "more texts")
        firsts = [(row["first"], row["address"]) for row in rows]
        require(len(set(firsts)) == len(rows), "each of them once")

    # What is typed, and which encoding.
    word = max(answer["rows"], key=lambda row: len(row["text"]))["text"].split()[0][:6]
    window.wanted.setText(word)
    fewer = ask("strings", 0, text=word, limit=500)["rows"]
    require(fewer and all(word.lower() in row["text"].lower() for row in fewer), "texts with it")
    wait_until(lambda: listed(window) == fewer, "the texts with it")
    window.wanted.setText("")
    wait_until(lambda: listed(window) == answer["rows"], "all texts again")
    window.only_complete.setChecked(True)
    require(all(row["complete"] for row in listed(window)), "only complete ones")
    window.only_complete.setChecked(False)
    index = window.encodings.findData("utf-16le")
    window.encodings.setCurrentIndex(index)
    window.encodings.activated.emit(index)
    require(all(row["encoding"] == "utf-16le" for row in listed(window)), "one encoding")
    window.encodings.setCurrentIndex(0)
    window.encodings.activated.emit(0)
    return answer


def check_one_text(module, window, rows):
    """Everything about a text, and what else was at its address."""
    row = max(rows, key=lambda row: row["versions"])
    item = next(item for item in items_of(window.table) if data_of(item) == row)
    window.table.setCurrentItem(item)
    versions = [data_of(other) for other in items_of(window.versions)]
    require(len(versions) == min(row["versions"], 50), "%d versions: %s" % (len(versions), row))
    require(all(other["address"] == row["address"] for other in versions), "at one address")
    require(strings.shown_text(row) in window.details.text(), "its details")
    take_picture(window.parent, "string-versions")
    press(window.make_menu(), "Go to the first event")
    wait_until(lambda: window.event["event"] == row["first"], "the first event")
    # The list stays, and so does what is selected.
    require(window.selected() == row, "the text is still selected")
    press(window.make_menu(), "Copy the text")
    require(clipboard() == row["text"], "the copy")
    press(window.make_menu(), "Memory at this address")
    memory = module.memory
    wait_until(lambda: memory.memory is not None, "memory: " + memory.message.text())
    require(memory.first == int(row["address"], 16), "the memory of the text")
    module.open_strings()
    if row["invocation"] is not None:
        press(window.make_menu(), "Its callers")
        chain = [data_of(item)["invocation"] for item in items_of(module.calls.callers)]
        wait_until(lambda: module.calls.event["event"] == row["event"], "its event")
        require(row["invocation"] in chain or module.calls.is_late, "its callers")
        module.open_strings()
    return len(versions)


def check_string_scopes(module, window, deepest):
    """Texts of a call, and those of a function, from the other window and the menu."""
    found = 0
    module.open_calls()
    module.calls.tabs.setCurrentIndex(0)
    for row in deepest[:6]:
        show(module, module.calls, deepest[0]["first"])
        for item in items_of(module.calls.callers):
            if data_of(item)["invocation"] == row["invocation"]:
                module.calls.callers.setCurrentItem(item)
        press(module.calls.make_menu(module.calls.selected()), "Texts that it used")
        wanted = ask("strings", 0, within=row["invocation"], limit=500)["rows"]
        require(listed(window) == wanted, "the texts of invocation %d" % row["invocation"])
        require("Only texts of" in window.filtered.text(), window.filtered.text())
        found += len(wanted)
        module.open_calls()
    module.open_strings()
    window.clears.click()
    require(not window.filtered.text(), "all texts again")
    for name in ("thread", "invocation", "all"):
        index = window.scopes.findData(name)
        window.scopes.setCurrentIndex(index)
        window.scopes.activated.emit(index)
        require(
            window.message.text() == "" and window.loaded, "%s: %s" % (name, window.message.text())
        )
    return found


def check_comparison(module, window):
    """What another recording has, which can be one of another program."""
    first = module.hub.active()
    fixture = os.path.join(os.path.dirname(python), "tests", "fixtures", "trace", "strings.rxt")
    path = os.environ.get("CHERNOBOG_TRACE_OTHER")
    other = ask("import", path or fixture, temporary=True)["recording"]
    module.hub.refresh()
    wait_until(lambda: module.hub.is_usable(other), "the other one")
    ask("select", first)
    module.hub.refresh()
    window.compares.setChecked(True)
    rows = listed(window)
    require(rows and not window.table.isColumnHidden(10), "the comparison")
    require(rows == ask("strings", 0, compare=True, limit=500)["rows"], "the same rows")
    name = module.hub.find(other)["name"]
    for item in items_of(window.table):
        found = data_of(item)["others"]
        require([entry["recording"] for entry in found] == [other], "one other recording")
        wanted = "%s: %s" % (name, strings.AGREEMENTS[found[0]["state"]])
        require(item.text(10) == wanted, item.text(10))
    states = {row["others"][0]["state"] for row in rows}
    require(not path or "same" in states, "the same texts: %s" % states)
    say("in another recording: %s" % ", ".join(sorted(states)))
    take_picture(window.parent, "strings-compared")
    window.compares.setChecked(False)
    require(window.table.isColumnHidden(10), "no comparison any more")
    ask("detach", other)
    module.hub.refresh()


# ---- Other places ----


def check_actions(module, function, rows):
    explained = []
    actions.explain = explained.append
    do = actions.CodeActions(module.hub, module)
    spot = type("Spot", (), dict(address=function, variable=None, register=None, data=None))
    do.show_callers(spot)
    require(module.calls.functions.function == function, "the callers of the function")
    do.show_strings(spot)
    wanted = ask("strings", 0, function="%#x" % function, limit=500)["rows"]
    require(listed(module.strings) == wanted, "the texts of the function")
    row = next((row for row in rows if row["database_address"]), None)
    if row:
        spot.data = int(row["database_address"], 16)
        do.show_strings(spot)
        shown = listed(module.strings)
        require(row["first"] in [other["first"] for other in shown], "the texts of the data")
    module.strings.clears.click()
    return bool(row)


def called_functions():
    return ask("calls", 0, count=True, functions=True, limit=200)["rows"]


def check_evidence(module):
    """The older window about strings has them, too."""
    function = snapshot = None
    for row in called_functions():
        if row["database_address"]:
            function = int(row["database_address"], 16)
            snapshot = chernobog_evidence.load_inspection(function)
            if snapshot["recorded"]["rows"]:
                break
    require(snapshot["recorded"]["problem"] is None, "%s" % snapshot["recorded"])
    if not snapshot["recorded"]["rows"]:
        say("no function has texts for the older window")
        return 0
    form = chernobog_evidence.EvidenceForm(function, snapshot)
    form.Show("evidence", options=ida_kernwin.PluginForm.WOPN_PERSIST)
    QtWidgets.QApplication.processEvents()
    table = form.tables["use_strings"]
    require(table.topLevelItemCount() == len(snapshot["recorded"]["rows"]), "the recorded texts")
    form.tabs.setCurrentWidget(table)
    table.setCurrentItem(table.topLevelItem(0))
    row = snapshot["recorded"]["rows"][0]
    require("recorded" in table.topLevelItem(0).text(2), "they say what they are")
    require(form.recorded_current and form.jump.isEnabled() == (row["site"] != "0x0"), "current")
    take_picture(form.parent, "evidence")
    ask("select", 0, keep_active=True, events="0:1")
    form.poll()
    require(not form.recorded_current and not form.jump.isEnabled(), "no longer the same question")
    require("historical" in form.status.text(), form.status.text())
    ask("select", 0, keep_active=True, everything=True)
    form.poll()
    require(form.recorded_current, "and again")
    form.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    module.hub.refresh()
    return len(snapshot["recorded"]["rows"])


def check_observations(module):
    """The same window has what recordings have seen, apart from the runs of rax."""
    found = (row["database_address"] for row in called_functions())
    functions = [int(address, 16) for address in found if address]
    # At best one about which IDA concludes something, too.
    function = next(
        (
            function
            for function in functions
            if len(chernobog_evidence.observe(function).observations["rows"]) > 1
        ),
        functions[0],
    )
    ask("priority", mode="observed", deterministic=True)
    ida_hexrays.mark_cfunc_dirty(function)
    ida_hexrays.decompile(function)
    form = chernobog_evidence.EvidenceForm(function, chernobog_evidence.load_inspection(function))
    form.Show("observations", options=ida_kernwin.PluginForm.WOPN_PERSIST)
    QtWidgets.QApplication.processEvents()
    table, order = form.tables["observations"], form.tables["solver_order"]
    rows = form.observed.observations["rows"]
    require(rows and table.topLevelItemCount() == len(rows), "observations")
    require(order.topLevelItemCount() == len(form.observed.checks["rows"]), "checks")
    form.tabs.setCurrentWidget(table)
    table.setCurrentItem(table.topLevelItem(0))

    # What is shown is what the recording has.
    seen = json.loads(form.detail.toPlainText().split("\n\n", 1)[1])
    event = ask("events", 0, events="%d:%d" % (seen["event"], seen["event"] + 1))["rows"][0]
    for name in ("event", "lane", "process", "context", "window", "address", "database_address"):
        require(seen[name] == event[name], "%s: %s" % (name, seen[name]))
    require(seen["recording"]["identity"] == ask("status", 0)["details"]["identity"], "whose")
    for name in ("module", "mapping", "completeness", "captured", "not_captured", "type"):
        require(seen[name], "no " + name)
    require("no proof" in form.detail.toPlainText(), "what it is not")
    require(form.jump.isEnabled(), "its place")
    take_picture(form.parent, "observations")

    def is_current():
        form.observed.next_time = 0
        form.poll()
        is_marked = "(historical)" in table.topLevelItem(0).text(2)
        require(is_marked != form.jump.isEnabled(), "a mark and no way to it")
        return not is_marked

    require(is_current(), "nothing has changed")
    ask("select", 0, keep_active=True, events="0:1")
    require(not is_current(), "another part of the recording")
    ask("select", 0, keep_active=True, everything=True)
    require(is_current(), "the same part again")
    place = int(seen["database_address"], 16)
    byte = ida_bytes.get_byte(place)
    ida_bytes.patch_byte(place, byte ^ 1)
    require(not is_current(), "other code")
    ida_bytes.patch_byte(place, byte)
    require(is_current(), "the same code again")
    for index in range(order.topLevelItemCount()):
        order.setCurrentItem(order.topLevelItem(index))
        require("only choose the order" in form.detail.toPlainText(), form.detail.toPlainText())
    checks = order.topLevelItemCount()
    ask("priority", mode="off", deterministic=False)
    form.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    module.hub.refresh()
    return len(rows), checks


def check_speed(module, events):
    for name, window in (("calls", module.open_calls()), ("strings", module.open_strings())):
        times = []
        for event in events:
            module.hub.shown_event = (window.number, event)
            start = time.perf_counter()
            window.refresh()
            window.parent.repaint()
            times.append(1000 * (time.perf_counter() - start))
        middle = sorted(times)[len(times) // 2]
        say("showing %s takes %.1f ms" % (name, middle))
        require(middle < 250, "%s take %.1f ms" % (name, middle))


def check_missing(module, window):
    """A recording without memory has calls, but no texts, and says so."""
    text = window.message.text()
    require(not listed(window) and "recording" in text, "why: " + text)
    explained = []
    actions.explain = explained.append
    do = actions.CodeActions(module.hub, module)
    context = type("Context", (), dict(cur_ea=ida_kernwin.get_screen_ea()))
    context.widget, context.widget_type = (
        ida_kernwin.find_widget("IDA View-A"),
        ida_kernwin.BWN_DISASM,
    )
    do.run("show_strings", context)
    require(len(explained) == 1, "a reason for the action")
    say("without memory: %s / %s" % (text, explained[0]))
    problem = chernobog_evidence.load_recorded_strings(ida_kernwin.get_screen_ea())["problem"]
    require(problem, "a reason in the older window")


def use_windows():
    module = view.TraceModule()
    require(ida_kernwin.process_ui_action(view.CALLS_ACTION), "the action does not work")
    window = module.calls
    wait_until(window.parent.isVisible, "the window")
    window.parent.window().resize(1500, 950)
    require("No recording" in window.message.text(), window.message.text())
    ask("import", recording, temporary=True)
    hub = module.hub
    hub.refresh()
    wait_until(hub.current_event, "the recording")
    if ask("status", 0)["mapping"] == "ambiguous":
        ask("select", 0, all_spaces=True)
        hub.refresh()
    details = ask("status", 0)["details"]
    require("transitions" in details["available"], "the recording has calls")
    count = details["instructions"]
    events = random.Random(4).sample(range(count), min(count, 20))
    deepest = check_callers(module, window, events)
    check_buttons(window.parent)
    check_beside_code(window.parent)
    check_apart(window.parent, [window.used, window.restricts, window.tabs, window.details])
    say("%d callers, the calls of %d invocations" % (len(deepest), check_tree(module, window)))
    say("%d instructions in one invocation" % check_scope(module, window, deepest))
    function = check_functions(module, window)
    say("%d functions in a graph" % check_graph(module, function))
    module.open_calls()
    check_call_menu(module, window, deepest)

    require(ida_kernwin.process_ui_action(view.STRINGS_ACTION), "the action does not work")
    texts = module.strings
    show(module, texts, events[0])
    if "reads" in details["unavailable"]:
        check_missing(module, texts)
    else:
        check_values(module, function)
        module.open_strings()
        answer = check_strings(module, texts)
        check_buttons(texts.parent)
        check_apart(texts.parent, [texts.wanted, texts.table, texts.versions, texts.state])
        versions = check_one_text(module, texts, answer["rows"])
        say("%d texts, up to %d at one address" % (answer["count"], versions))
        say("%d texts of calls" % check_string_scopes(module, texts, deepest))
        check_comparison(module, texts)
        check_actions(module, function, answer["rows"])
        say("%d texts in the evidence" % check_evidence(module))
        check_speed(module, events)
    say("%d observations and %d checks in the evidence" % check_observations(module))

    ask("detach", 0)
    hub.refresh()
    for closed in (window, texts):
        require("No recording" in closed.message.text(), closed.message.text())
    for table in (window.callers, window.tree, texts.table, texts.versions):
        require(not items_of(table), "nothing old stays")
    # As when IDA closes the database.
    del module
    QtCore.QCoreApplication.processEvents()
    require(not hub.widgets, "all windows are closed")
    require(not ida_kernwin.find_widget(call_graph.TITLE), "and the graph")


run_when_shown(use_windows, "trace-calls")
