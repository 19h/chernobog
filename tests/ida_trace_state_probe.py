"""Use the windows about registers, memory and values in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, which has registers and memory. CHERNOBOG_VIEW_MODULE is the file of the
companion. With CHERNOBOG_VIEW_PICTURES, pictures of the windows are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_state_probe.py
"""

import json
import os
import random
import sys
import time

import ida_hexrays
import ida_kernwin
import ida_lines
from PySide6 import QtCore, QtGui, QtWidgets

# This file is run as a copy.
python = os.path.dirname(os.environ["CHERNOBOG_VIEW_MODULE"])
sys.path.append(os.path.join(os.path.dirname(python), "tests"))

from trace_view_tools import (
    check_apart,
    check_beside_code,
    check_buttons,
    click,
    recording,
    require,
    run_when_shown,
    take_picture,
    view,
    wait,
    wait_until,
)

from chernobog_trace import actions, ask, note_modes, places, values_view
from chernobog_trace.widgets import ROLE, items_of

STACKS = ("rsp", "sp")


def clipboard():
    return QtWidgets.QApplication.clipboard().text()


def shown_event(module):
    return module.hub.shown_event[1]


def show(module, window, event):
    """Chooses an event, and waits until a window shows it."""
    module.hub.choose_event(module.hub.active(), event)
    wait_until(lambda: window.event and window.event["event"] == event, "event %d" % event)


def check_layout(window, parts):
    check_buttons(window.parent)
    check_apart(window.parent, parts)


def menu_action(window, text):
    menu = window.make_menu()
    found = [action for action in menu.actions() if action.text() == text]
    require(found, "the menu has %s: %s" % (text, [action.text() for action in menu.actions()]))
    return found[0]


# ---- Registers ----


def register_items(window):
    return {item.data(0, ROLE)[0]: item for item in items_of(window.table)}


def check_registers(module, events):
    window = module.open_registers()
    wait_until(lambda: window.entries, "the registers: " + window.message.text())
    has_vectors = window.vectors.isVisible()
    window.vectors.setChecked(True)
    source = random.Random(2)
    for event in source.sample(events, 12):
        number = event["event"]
        show(module, window, number)
        require("Event %s of" % f"{number:,}" in window.position.text(), window.position.text())
        rows = ask("registers", 0, event=number, parts=True)["rows"]
        items = register_items(window)
        require(list(items) == [row["register"] for row in rows], "all registers")
        for row in rows:
            item = items[row["register"]]
            texts = [item.text(1), item.text(2)]
            require(texts == [row["before"] or "?", row["after"] or "?"], "%s: %s" % (row, texts))
            require(item.font(2).bold() == (row["before"] != row["after"]), "what is changed")
            require(item.childCount() >= len(row["parts"]) + len(row["fields"]), "the parts")
        window.only_set.setChecked(True)
        set_here = [row["register"] for row in rows if row["set"]]
        require(list(register_items(window)) == set_here, "only what is set")
        window.only_set.setChecked(False)
    if has_vectors:
        window.lanes.setCurrentIndex(1)
        window.lanes.activated.emit(1)
        vector = next(row["register"] for row in rows if row["class"] == "vector")
        item = register_items(window)[vector]
        lanes = item.child(item.childCount() - 1).text(0)
        require(lanes == window.lanes.currentText(), "the parts of a vector: " + lanes)

    # What somebody has opened and selected stays like that.
    show(module, window, events[0]["event"])
    name = next(name for name, item in register_items(window).items() if item.childCount())
    register_items(window)[name].setExpanded(True)
    window.table.setCurrentItem(register_items(window)[name].child(0))
    show(module, window, events[1]["event"])
    item = register_items(window)[name]
    require(item.isExpanded() and window.selected() == (name, 0), "a selected part")
    window.wanted.setText(name)
    require(name in register_items(window), "the register that is looked for")
    require(len(items_of(window.table)) < len(rows), "only some registers")
    take_picture(window.parent, "registers")
    check_layout(window, [window.wanted, window.table, window.position, window.message])

    # From change to change.
    changing = next(
        name
        for event in events[len(events) // 2 :]
        for name in event["registers"]
        if name in register_items_all(window)
    )
    window.wanted.setText("")
    window.table.setCurrentItem(register_items(window)[changing])
    start = events[len(events) // 2]
    show(module, window, start["event"])
    options = {name: start[name] for name in ("lane", "context") if start[name] is not None}
    for is_forward in (True, True, False, False, False):
        number = window.event["event"]
        side = {"from": number + 1} if is_forward else {"before": number}
        wanted = ask("events", 0, changes=changing, limit=1, **side, **options)["rows"]
        window.go_to_change(is_forward)
        if not wanted:
            require("There is no" in window.message.text(), window.message.text())
            break
        wait_until(lambda: window.event["event"] == wanted[0]["event"], "the change")
    before = window.event["event"]
    window.step(True)
    wait_until(lambda: window.event["event"] > before, "the next instruction")
    window.step(False)
    wait_until(lambda: window.event["event"] == before, "and back")
    window.place.setText("nonsense")
    window.go_to_typed()
    require("not the number" in window.message.text(), window.message.text())
    menu_action(window, "Copy as JSON").trigger()
    copied = json.loads(clipboard())
    require(copied["register"] == changing and copied["event"] == before, "the copied register")
    return window


def register_items_all(window):
    return [entry.name for entry in window.entries]


# ---- Memory ----


def cells(window):
    """The texts of all units that are shown."""
    model = window.table.memory
    return [
        model.data(model.index(row, column))
        for row in range(model.rowCount())
        for column in range(model.columnCount() - 1)
    ]


def choose(box, value):
    index = box.findData(value)
    box.setCurrentIndex(index)
    box.activated.emit(index)


def hex_cells(answer):
    texts = []
    for row in answer["rows"]:
        data = row["bytes"] or "??" * row["size"]
        texts += [data[at : at + 2] for at in range(0, len(data), 2)]
    return texts


def check_memory(module, events):
    stack = next(name for name in STACKS if name in named_registers(events[0]))
    window = module.open_memory()
    accessing = [event for event in events if event["accesses"]]
    event = next(event for event in accessing if event["accesses"][0]["kind"] == "write")
    show(module, window, event["event"])
    window.show("")
    access = event["accesses"][0]
    require(window.first == int(access["address"], 16), "what the instruction uses")
    choose(window.moments, "after")
    answer = ask(
        "memory", 0, event=event["event"], recorded_address=access["address"], size=256,
        moment="after",
    )  # fmt: skip
    require(cells(window) == hex_cells(answer), "the memory after the event")
    model = window.table.memory
    require(model.font(0, 1).bold(), "the instruction has written it")
    require("written by event %s" % f"{event['event']:,}" in model.tip(0, 1), model.tip(0, 1))
    choose(window.moments, "before")

    source = random.Random(4)
    for event in source.sample(events, 10):
        show(module, window, event["event"])
        window.show(stack)
        value = named_registers(event)[stack]
        require(window.first == value, "the stack: %#x" % window.first)
        answer = ask("memory", 0, event=event["event"], recorded_address=value, size=256)
        require(cells(window) == hex_cells(answer), "the memory of the stack")
        choose(window.kinds, "signed")
        choose(window.units, 4)
        data = "".join(hex_cells(answer))
        number = bytes.fromhex(data[:8]) if "?" not in data[:8] else None
        wanted = "?" if number is None else str(int.from_bytes(number, "little", signed=True))
        require(cells(window)[0] == wanted, "a number: %s" % cells(window)[0])
        choose(window.kinds, "hex")
        choose(window.units, 1)
    take_picture(window.parent, "memory")
    check_layout(
        window, [window.address, window.table, window.position, window.mapping, window.details]
    )

    check_pages(window, stack)
    check_pointers(window, stack, events)
    check_comparison(module, window, accessing)
    check_uses(module, window, accessing)
    check_allocations(module, window)
    window.show("no such place")
    require("not an address" in window.message.text(), window.message.text())
    require(not window.memory and not cells(window), "nothing old is shown")
    return window


def named_registers(event):
    from chernobog_trace.registers import values_by_name

    return values_by_name(ask("registers", 0, event=event["event"], parts=True), "before")


def check_pages(window, stack):
    first = window.first
    window.turn_page(True)
    require(window.first == first + 256, "the next page")
    window.turn_page(False)
    require(window.first == first, "and back")
    window.table.select_span(4, 8)
    require(window.table.selected_span() == (4, 8), "the selected bytes")
    require("%#x, 4 bytes" % (first + 4) in window.details.text(), window.details.text())
    choose(window.sizes, 64)
    require(window.table.selected_span() == (4, 8), "they stay selected")
    window.show(stack + "+4")
    require(window.first == first + 4, "an offset")
    require(window.table.selected_span() == (0, 4), "the same bytes are selected")
    choose(window.sizes, 256)


def check_pointers(window, stack, events):
    """Where numbers in the memory of the stack lead."""
    size = 8 if window.status["details"]["architecture"] != "aarch32" else 4
    window.show(stack)
    choose(window.kinds, "pointer")
    choose(window.units, size)
    found = []
    for event in events[:: max(len(events) // 40, 1)]:
        if found:
            break
        show_event(window, event)
        found = list(window.memory.pointers.items())
    for at, place in found:
        row, model = at // 16, window.table.memory
        text = model.data(model.index(row, model.columnCount() - 1))
        require(places.location_text(place) in text, "where it points to: " + text)
    print("[chernobog][trace-state] %d pointers to the program" % len(found))
    choose(window.kinds, "hex")
    choose(window.units, 1)


def show_event(window, event):
    window.hub.choose_event(window.number, event["event"])
    wait_until(lambda: window.event["event"] == event["event"], "event %d" % event["event"])


def check_comparison(module, window, accessing):
    """A write makes a difference."""
    write = next(
        (event, access)
        for event in accessing
        for access in event["accesses"]
        if access["kind"] == "write" and is_changing(event, access)
    )
    event, access = write
    show(module, window, event["event"])
    window.show(access["address"], space=2)
    window.compares.setChecked(True)
    require("different: 0 bytes" in window.comparison.text(), window.comparison.text())
    choose(window.moments, "after")
    require("different: 0 bytes" not in window.comparison.text(), window.comparison.text())
    model = window.table.memory
    require(model.is_different(0, access["size"]), "the byte that is different")
    require("At event" in model.tip(0, access["size"]), model.tip(0, access["size"]))
    take_picture(window.parent, "memory-compared")
    window.compares.setChecked(False)
    require(not window.comparison.text() and not window.other, "no comparison any more")
    choose(window.moments, "before")


def is_changing(event, access):
    place = {"recorded_address": access["address"], "size": access["size"]}
    before, after = (
        ask("memory", 0, event=event["event"], moment=moment, **place)["rows"]
        for moment in ("before", "after")
    )
    known = all(row["bytes"] for row in before + after)
    return known and [row["bytes"] for row in before] != [row["bytes"] for row in after]


def check_uses(module, window, accessing):
    event = accessing[len(accessing) // 2]
    access = event["accesses"][0]
    show(module, window, event["event"])
    window.show(access["address"], space=2)
    window.table.select_span(0, access["size"])
    window.shows_uses.setChecked(True)
    wait_until(lambda: window.panel.table.topLevelItemCount(), "the uses")
    options = {"recorded_address": access["address"], "size": access["size"], "uses": "all"}
    rows = ask("memory", 0, event=event["event"], limit=5000, **options)["rows"]
    shown = [item.data(0, ROLE) for item in items_of(window.panel.table)]
    wanted = [row["event"] for row in rows]
    require(shown and event["event"] in shown, "this event uses it")
    at = wanted.index(shown[0])
    require(wanted[at : at + len(shown)] == shown, "the uses in their order")
    bold = [item for item in items_of(window.panel.table) if item.font(0).bold()]
    require([item.data(0, ROLE) for item in bold] == [event["event"]], "the current one")
    take_picture(window.parent, "memory-uses")
    window.panel.only_changes.setChecked(True)
    kinds = {item.text(1) for item in items_of(window.panel.table)}
    require("Read" not in kinds, "only changes: %s" % kinds)

    changes = [row["event"] for row in rows if row["kind"] in ("write", "change")]
    for is_forward in (False, True):
        number = window.event["event"]
        window.table.select_span(0, access["size"])
        window.go_to_change(is_forward)
        side = [at for at in changes if at is not None and (at > number) == is_forward]
        side = [at for at in side if at != number]
        if side:
            target = side[0] if is_forward else side[-1]
            wait_until(lambda: window.event["event"] == target, "a change")
        else:
            require("There is no" in window.message.text(), window.message.text())
    window.shows_uses.setChecked(False)


def check_allocations(module, window):
    """The line about malloc and similar functions, and the way to its calls."""
    show(module, window, 0)
    window.show("0x10", space=2)
    wait_until(lambda: window.allocation.text().strip(), "a line about nothing")
    require(not window.owner, "nothing was allocated at 0x10")
    rows = ask("allocations", 0, limit=5000)["rows"]
    known = [row for row in rows if row["function"] and (row["size"] or 0) > 8]
    for row in random.Random(5).sample(known, min(8, len(known))):
        # The process that was forked did not run yet when its origin allocated it.
        show(module, window, row["until"] if row["inherited"] else row["from"])
        window.show(row["address"], space=2)
        window.table.select_span(5, 6)
        wait_until(lambda: window.owner, "the allocation: " + window.allocation.text())
        text = window.allocation.text()
        wanted = "Block of %s byte" % f"{row['size']:,}"
        require(text.startswith(wanted) and "at offset 0x5 · " in text, text)
        require("%s in " % row["function"] in text, text)
        require(("never released" in text) == (row["until"] is None), text)
        require(("forked" in text) == row["inherited"], text)
        # A menu that is opened at once knows it, too.
        window.table.select_span(0, 1)
        release = menu_action(window, "Go to its release")
        require(release.isEnabled() == (row["until"] is not None), "a release")
        require("at its start" in window.allocation.text(), window.allocation.text())
        menu_action(window, "Go to its allocation").trigger()
        wait_until(lambda: window.event["event"] == row["call"], "its call")  # noqa: B023
    if known:
        take_picture(window.parent, "memory-allocation")
        times = []
        for row in known[:20]:
            start = time.perf_counter()
            window.ask_owner(int(row["address"], 16))
            times.append(1000 * (time.perf_counter() - start))
        print("[chernobog][trace-state] an allocation takes %.1f ms" % sorted(times)[-1])
        require(sorted(times)[-1] < 100, "allocations take too long")
    print("[chernobog][trace-state] %d allocations" % len(rows))
    window.shows_owner.setChecked(False)
    require(not window.allocation.text() and not window.owner, "no allocation any more")
    require(not menu_action(window, "Go to its allocation").isEnabled(), "nowhere to go")
    window.shows_owner.setChecked(True)
    wait_until(lambda: window.allocation.text().strip(), "the line again")


# ---- Values ----


def check_values(module, events):
    known = [event for event in events if event["code"] == "same" and event["registers"]]
    event = known[len(known) // 2]
    name = next(iter(event["registers"]))
    address = event["database_address"]
    window = module.open_values()
    require("Choose an instruction" in window.message.text(), window.message.text())
    show(module, window, event["event"])
    window.address.setText(address)
    window.what.setEditText(name + ":after")
    window.show_typed()
    answer = ask("values", 0, address=address, of=name + ":after", limit=values_view.MOST_VALUES)
    rows = [item.data(0, ROLE)["row"] for item in items_of(window.values)]
    require(rows == answer["rows"], "the values: " + window.message.text())
    require("Observed" in window.summary.text(), window.summary.text())
    require(f"at event {event['event']:,}" in window.current.text(), window.current.text())
    window.tabs.setCurrentWidget(window.history_page)
    history = ask("values", 0, address=address, of=name + ":after", history=True, limit=200)
    shown = [item.data(0, ROLE)["event"] for item in items_of(window.history)]
    require(event["event"] in shown, "the history")
    require(shown[: len(history["rows"])] == [row["event"] for row in history["rows"]], "all")
    require(window.history.currentItem().data(0, ROLE)["event"] == event["event"], "the current")
    take_picture(window.parent, "values")
    choose(window.scopes, "before")
    require(window.answer["known"] <= answer["known"], "a part of the executions")
    last = [item.data(0, ROLE)["event"] for item in items_of(window.history)][-1]
    require(last == event["event"], "nothing later")
    choose(window.scopes, "all")
    window.go_to_observation(True)
    later = [at for at in shown if at > event["event"]]
    if later:
        wait_until(lambda: window.event["event"] == later[0], "the next observation")
    window.what.setEditText("no-register")
    window.show_typed()
    require("no-register" in window.message.text(), window.message.text())
    require(not items_of(window.values), "nothing old is shown")
    check_layout(window, [window.address, window.tabs, window.position, window.summary])
    return window


def check_variables(module, window, events):
    """Compares a variable with the plugin's own answers."""
    addresses = {int(event["database_address"], 16) for event in events}
    starts = {function_start(address) for address in addresses} - {None}
    best = None
    for start in sorted(starts):
        for row in ask("variables", 0, function=start)["rows"]:
            count = sum(entry["problem"] is None for entry in row["definitions"])
            if best is None or count > best[0]:
                best = count, start, row
    require(best and best[0], "no variable can be observed")
    _, start, variable = best
    module.show_variable(start, variable["name"])
    require(window.source and window.source.title == variable["name"], window.message.text())
    require(len(window.variables) + 1 == window.names.count(), "all variables")
    places_ = window.source.options()
    answer = ask("values", 0, limit=1000, **places_)
    require(window.answer["known"] == answer["known"], "how often it has a value")
    shown = [item.text(1) for item in items_of(window.places)]
    require(len(shown) == len(variable["definitions"]), "where it gets values")
    require(variable["type"] in window.heading.text(), window.heading.text())
    take_picture(window.parent, "values-variable")
    return start, variable["name"]


def function_start(address):
    ranges = places.function_range(address)
    return int(ranges[0].partition(":")[0], 16) if ranges else None


# ---- Menus ----


def check_actions(module, events, function, name):
    explained = []
    actions.explain = explained.append

    def spot(address, **members):
        found = {"address": address, "variable": None, "register": None, "data": None}
        found.update(members)
        return type("Spot", (), found)

    do = actions.CodeActions(module.hub, module)
    event = events[len(events) // 3]
    address = int(event["database_address"], 16)
    rows = ask("events", 0, address=address, limit=100000)["rows"]
    do.go_to_first(spot(address))
    require(shown_event(module) == rows[0]["event"], "the first execution")
    do.go_to_last(spot(address))
    require(shown_event(module) == rows[-1]["event"], "the last execution")
    window = module.timeline
    require(window.event()["event"] == rows[-1]["event"], "the timeline goes there")
    # The timeline tells the others where it goes.
    window.go_to(rows[0]["event"])
    require(shown_event(module) == rows[0]["event"], "from the timeline")
    wait_until(lambda: module.registers.event["event"] == rows[0]["event"], "the registers")
    do.show_registers(spot(address))
    require(shown_event(module) == rows[0]["event"], "it is at such an event already")
    do.copy_observation(spot(address))
    copied = json.loads(clipboard())
    require(copied["instruction"]["event"] == rows[0]["event"], "the observation")
    require(copied["registers"], "with its registers")
    do.show_targets(spot(address))
    require(module.values.answer["known"], "where it went: " + module.values.message.text())
    do.show_memory(spot(address, data=address))
    require(module.memory.address.text() == "%#x" % address, "the memory of the program")
    require(module.memory.option == "address", "in the database")
    do.show_values(spot(function, variable=name))
    require(module.values.source.title == name, "the variable")

    # From the window with the cursor.
    ida_kernwin.jumpto(address)
    ida_kernwin.activate_widget(ida_kernwin.find_widget("IDA View-A"), True)
    QtWidgets.QApplication.processEvents()
    require(ida_kernwin.process_ui_action(view.LAST_ACTION), "the action")
    QtWidgets.QApplication.processEvents()
    require(shown_event(module) == rows[-1]["event"], "the action for the cursor")
    require(not explained, "nothing to explain: %s" % explained)
    if ida_hexrays.init_hexrays_plugin():
        check_cursor(function)
    unused = next(at for at in range(address + 1, address + 64) if not runs(at))
    ida_kernwin.jumpto(unused)
    context = type("Context", (), {})
    context.cur_ea = unused
    context.widget_type = ida_kernwin.BWN_DISASM
    context.widget = ida_kernwin.find_widget("IDA View-A")
    do.run("show_registers", context)
    require(explained and "did not run" in explained[0], "the reason: %s" % explained)


def menu_texts(menu):
    return [action.text().replace("&", "").partition("\t")[0] for action in menu.actions()]


def submenu(menu, title):
    """A menu in another one. IDA fills some of them when they are shown."""
    found = [action.menu() for action in menu.actions() if action.text().replace("&", "") == title]
    require(found and found[0], "%s in %s" % (title, menu_texts(menu)))
    found[0].aboutToShow.emit()
    return found[0]


def check_main_menu(window):
    # What Python has of a menu lives as long as what it has of the window.
    top = window.parent.window()
    bar = top.findChild(QtWidgets.QMenuBar)
    require(bar, "the main window has a menu: %s" % top)
    menu = submenu(bar, "Chernobog")
    texts = menu_texts(menu)
    for _, _, title, _ in view.WINDOWS:
        require(title in texts, "%s in the menu: %s" % (title, texts))
    notes = submenu(menu, "Notes in the pseudocode")
    require(menu_texts(notes) == [title for _, title, _ in note_modes.MODES], menu_texts(notes))


def popup_texts(widget):
    """What the menu for the right button of the mouse has, with the parts of Chernobog."""
    form = ida_kernwin.PluginForm.TWidgetToPySideWidget(widget)
    is_area = isinstance(form, QtWidgets.QAbstractScrollArea)
    area = form if is_area else form.findChild(QtWidgets.QAbstractScrollArea)
    target = area.viewport()
    found = []

    def read():
        menu = QtWidgets.QApplication.activePopupWidget()
        if menu is None:
            return
        try:
            own = submenu(menu, "Chernobog")
            found.append(menu_texts(own))
            if "Notes in the pseudocode" in found[0]:
                notes = submenu(own, "Notes in the pseudocode")
                found.append([(a.text(), a.isChecked()) for a in notes.actions()])
        finally:
            menu.close()

    QtCore.QTimer.singleShot(300, read)
    point = QtCore.QPoint(target.width() // 3, target.height() // 3)
    click(target, point, QtCore.Qt.MouseButton.RightButton)
    if not found:
        reason = QtGui.QContextMenuEvent.Reason.Mouse
        event = QtGui.QContextMenuEvent(reason, point, target.mapToGlobal(point))
        QtWidgets.QApplication.sendEvent(target, event)
    wait(400)
    require(found, "no menu for %s" % target)
    return found


def check_menus(module, function):
    check_main_menu(module.registers)
    titles = [title for _, _, title, _ in view.HERE]
    ida_kernwin.jumpto(function)
    widget = ida_kernwin.find_widget("IDA View-A")
    ida_kernwin.activate_widget(widget, True)
    (texts,) = popup_texts(widget)
    require(texts[: len(titles)] == titles, "the menu of the disassembly: %s" % texts)
    if not ida_hexrays.init_hexrays_plugin():
        return
    module.choose_notes("detailed")
    opened = ida_hexrays.open_pseudocode(function, 0)
    ida_kernwin.activate_widget(opened.ct, True)
    texts, notes = popup_texts(opened.ct)
    require(texts[: len(titles)] == titles, "the menu of the pseudocode: %s" % texts)
    wanted = [(title, mode == "detailed") for mode, title, _ in note_modes.MODES]
    require(notes == wanted, "the notes in it: %s" % notes)
    module.choose_notes("off")


def runs(address):
    return ask("events", 0, address=address, count=True)["count"] > 0


def check_cursor(function):
    """Finds variables under the cursor of the pseudocode."""
    opened = ida_hexrays.open_pseudocode(function, 0)
    text = opened.cfunc.get_pseudocode()
    names = {variable.name for variable in opened.cfunc.get_lvars() if variable.name}
    context = type("Context", (), {})
    context.widget, context.widget_type = opened.ct, ida_kernwin.BWN_PSEUDOCODE
    context.cur_ea = function
    found = set()
    for line in range(text.size()):
        plain = ida_lines.tag_remove(text[line].line)
        for column in range(0, len(plain), 2):
            place = ida_kernwin.get_custom_viewer_place(opened.ct, False)[0]
            ida_kernwin.jumpto(opened.ct, place.makeplace(None, line, 0), column, 0)
            spot = actions.Spot(context)
            if spot.variable:
                require(spot.variable in names, "a variable: %s" % spot.variable)
                require(spot.variable in plain, "%s in %s" % (spot.variable, plain))
                found.add(spot.variable)
    require(found, "no variable under the cursor")
    print("[chernobog][trace-state] %d variables under the cursor" % len(found))


def check_notes(module, events):
    if not ida_hexrays.init_hexrays_plugin():
        return
    module.choose_notes("standard")
    require(ask("annotations")["mode"] == "standard", "the notes")
    module.choose_notes("historical")
    for event in (events[5], events[-5]):
        module.hub.choose_event(module.hub.active(), event["event"])
        wait_until(lambda: ask("annotations")["event"] == event["event"], "the notes follow")
    # There is only one recording.
    explained, explain = [], actions.explain
    actions.explain = explained.append
    module.choose_notes("differential")
    actions.explain = explain
    require(explained == [note_modes.NO_OTHER], "what is missing: %s" % explained)
    require(ask("annotations")["mode"] == "historical", "the notes stay as they were")
    module.choose_notes("off")
    module.hub.choose_event(module.hub.active(), events[0]["event"])
    wait(300)
    require(ask("annotations")["mode"] == "off", "no notes any more")


def check_speed(module, events):
    source = random.Random(8)
    for name, window in (("registers", module.registers), ("memory", module.memory)):
        times = []
        for event in source.sample(events, 20):
            module.hub.shown_event = (window.number, event["event"])
            start = time.perf_counter()
            window.refresh()
            window.parent.repaint()
            times.append(1000 * (time.perf_counter() - start))
        middle = sorted(times)[len(times) // 2]
        print("[chernobog][trace-state] showing %s takes %.1f ms" % (name, middle))
        require(middle < 250, "%s take %.1f ms" % (name, middle))


def check_other_recording(module):
    """Without the timeline, the windows show the recording that is made the active one."""
    if module.timeline:
        module.timeline.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    first = module.hub.active()
    module.hub.choose_event(first, 5)
    fixture = os.path.join(os.path.dirname(python), "tests", "fixtures", "trace", "memory.rxt")
    other = ask("import", fixture, temporary=True)["recording"]
    for number in (other, first):
        wait_until(lambda number=number: is_ready(module.hub, number), "the recording")
        ask("select", number)
        module.hub.refresh()
        for window in (module.registers, module.memory):
            wait_until(lambda: window.number == number, "recording %d" % number)  # noqa: B023
            require(window.event["event"] == 0, "its first event")
        rows = ask("registers", number, event=0)["rows"]
        require(list(register_items(module.registers)) == visible(module, rows), "its registers")
    ask("detach", other)
    module.hub.refresh()


def is_ready(hub, number):
    hub.refresh()
    return hub.is_usable(number)


def visible(module, rows):
    has_vectors = module.registers.vectors.isChecked()
    return [row["register"] for row in rows if has_vectors or row["class"] != "vector"]


def check_missing(module, events):
    """A recording without registers and memory. The windows say so."""
    explained = []
    actions.explain = explained.append
    event = events[len(events) // 2]
    address = int(event["database_address"], 16)
    spot = type("Spot", (), dict(address=address, variable=None, register=None, data=address))
    do = actions.CodeActions(module.hub, module)
    module.open_registers()
    module.open_memory()
    module.open_values()
    show(module, module.registers, event["event"])
    for window, word in ((module.registers, "register"), (module.memory, "memory")):
        text = window.message.text()
        require("recording" in text and word in text, "why: " + text)
        print("[chernobog][trace-state] without them: " + text)
    require(not items_of(module.registers.table), "no register looks like a zero")
    require(not cells(module.memory), "and no byte")
    ida_kernwin.jumpto(address)
    context = type("Context", (), dict(cur_ea=address, widget_type=ida_kernwin.BWN_DISASM))
    context.widget = ida_kernwin.find_widget("IDA View-A")
    for method in ("show_registers", "show_memory"):
        count = len(explained)
        do.run(method, context)
        require(len(explained) == count + 1, "a reason for %s" % method)
        print("[chernobog][trace-state] the action says: " + explained[-1])
    # Where branches went is known anyway.
    do.show_targets(spot)
    do.copy_observation(spot)
    copied = json.loads(clipboard())
    require(copied["instruction"]["database_address"] == "%#x" % address, "the observation")
    require(not copied.get("registers"), "without registers: %s" % copied.get("registers"))


def use_windows():
    module = view.TraceModule()
    require(ida_kernwin.process_ui_action(view.REGISTERS_ACTION), "the action does not work")
    window = module.registers
    wait_until(window.parent.isVisible, "the window")
    window.parent.window().resize(1500, 950)
    QtWidgets.QApplication.processEvents()
    require("No recording" in window.message.text(), window.message.text())
    take_picture(window.parent, "registers-empty")
    ask("import", recording, temporary=True)
    module.hub.refresh()
    wait_until(lambda: module.hub.current_event(), "the recording")
    if ask("status", 0)["mapping"] == "ambiguous":
        ask("select", 0, all_spaces=True)
        module.hub.refresh()
    events = ask("events", 0, program=True, limit=4000)["rows"]
    if "registers" in ask("status", 0)["details"]["unavailable"]:
        check_missing(module, events)
    else:
        check_registers(module, events)
        check_beside_code(window.parent)
        check_memory(module, events)
        values = check_values(module, events)
        function, name = check_variables(module, values, events)
        check_actions(module, events, function, name)
        check_menus(module, function)
        check_notes(module, events)
        check_speed(module, events)
        check_other_recording(module)

    windows = (module.registers, module.memory, module.values)
    ask("detach", 0)
    module.hub.refresh()
    for window in windows:
        require("No recording" in window.message.text(), window.message.text())
        require(window.event is None, "no event any more")
        window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    if module.timeline and not module.timeline.is_closed:
        module.timeline.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    QtCore.QCoreApplication.processEvents()
    require(not module.hub.widgets, "all windows are closed")


run_when_shown(use_windows, "trace-state")
