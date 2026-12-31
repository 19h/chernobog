"""Use the trace manager in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, at best in several processes. CHERNOBOG_VIEW_MODULE is the file of the
companion. With CHERNOBOG_VIEW_PICTURES, pictures of the window are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_view_probe.py
"""

import gc
import os
import shutil
import sys

import ida_kernwin
from PySide6 import QtWidgets

# This file is run as a copy.
python = os.path.dirname(os.environ["CHERNOBOG_VIEW_MODULE"])
sys.path.append(os.path.join(os.path.dirname(python), "tests"))

from trace_view_tools import (
    check_apart,
    check_buttons,
    place,
    recording,
    require,
    run_when_shown,
    take_picture,
    view,
    wait_until,
)

from chernobog_trace import ask, dialogs, manager, note_modes, texts
from chernobog_trace.widgets import CHECKED, ROLE, items_of


def item_texts(item):
    return [item.text(column) for column in range(item.columnCount())]


def open_tab(form, tab):
    form.tabs.setCurrentWidget(tab)
    QtWidgets.QApplication.processEvents()


def check_texts():
    """What needs no window."""
    require(texts.size_text(1023) == "1023 bytes", "small sizes")
    require(texts.size_text(3 << 20) == "3.0 MiB", "large sizes")
    row = {"status": "loading", "file": "present", "progress": {"done": 1, "total": 3}}
    require(manager.status_text(row) == "Loading 33%", "progress")
    row = {"status": "ready", "file": "missing", "progress": None}
    require(manager.status_text(row) == "Ready, file missing", "a missing file")
    space = {"space": 4, "process": None}
    require(texts.space_name(space) == "Address space 4", "a machine has no known processes")


def check_mapping(form):
    """Each process is chosen on its own, then all of them."""
    tab = form.mapping
    open_tab(form, tab)
    take_picture(form.parent, "mapping")
    items = items_of(tab.spaces)
    require(len(items) == len(form.recording.status["program"]["spaces"]), "the processes")
    if len(items) > 1:
        require("Ambiguous" in tab.state.text(), "a choice is necessary: " + tab.state.text())
        require(not tab.use_spaces.isEnabled(), "nothing is checked")
        items[1].setCheckState(0, CHECKED)
        wanted = [items[1].data(0, ROLE)]
        require(tab.use_spaces.isEnabled(), "one is checked")
        tab.use_spaces.click()
        require(form.recording.status["choice"] == {"spaces": wanted}, "the choice")
        require("Verified" in tab.state.text(), "one process: " + tab.state.text())
        require(tab.checked() == wanted, "the choice is shown")
        tab.use_all.click()
        require(len(tab.checked()) == len(items), "all are chosen")
        tab.automatic.click()
        require("Ambiguous" in tab.state.text(), "no choice any more")
        tab.use_all.click()
    require(items_of(form.table)[0].text(5) == "Verified", "the list shows the mapping")
    tab.address.setText("nonsense")
    tab.use_address.click()
    require("base" in form.message.text(), "a wrong address: " + form.message.text())
    tab.address.setText("")


def check_scope(form):
    tab = form.scope
    open_tab(form, tab)
    items = items_of(tab.contexts)
    require(len(items) > 1 and tab.contexts.currentItem() is items[0], "all threads")
    take_picture(form.parent, "scope")
    everything = ask("events", 0, count=True)["count"]
    tab.contexts.setCurrentItem(items[1])
    tab.first.setText("5")
    tab.use.click()
    require(ask("events", 0, count=True)["count"] < everything, "a smaller part")
    scope = form.recording.status["scope"]
    require(scope["events"].startswith("5:") and "context" in scope, "the scope: %s" % scope)
    require(tab.contexts.currentItem() is not items_of(tab.contexts)[0], "the thread is shown")
    require("part" in tab.state.text() and tab.first.text() == "5", "the part is shown")
    tab.use_everything.click()
    require(ask("events", 0, count=True)["count"] == everything, "everything again")


def check_layout(form):
    """Nothing overlaps, and every button shows its whole text."""
    for index in range(form.tabs.count()):
        open_tab(form, form.tabs.widget(index))
        check_buttons(form.parent)
        check_apart(form.parent, [form.table, form.tabs, form.message])
        tab = form.tabs.currentWidget()
        for table in tab.findChildren(QtWidgets.QTreeWidget):
            require(table.height() > 100, "a table is too small in " + type(tab).__name__)


def use_window():
    module = view.TraceModule()
    wanted = [*(name for name, *_ in view.WINDOWS + view.HERE), view.FOLLOW_ACTION]
    wanted += [view.NOTES_ACTION + mode for mode, *_ in note_modes.MODES]
    require(module.actions == wanted, "the actions: %s" % module.actions)
    require(ida_kernwin.process_ui_action(view.MANAGER_ACTION), "the action does not work")
    form = module.manager
    wait_until(form.parent.isVisible, "the window")
    form.parent.window().resize(1500, 950)
    QtWidgets.QApplication.processEvents()
    require(not form.properties.name.isEnabled(), "there is nothing to edit yet")
    take_picture(form.parent, "empty")

    # A file whose name needs care.
    copy = os.path.join(
        place, 'd\u00e9j\u00e0 "vu".rxt' if os.name != "nt" else "d\u00e9j\u00e0.rxt"
    )
    os.makedirs(place, exist_ok=True)
    shutil.copyfile(recording, copy)
    form.import_files([copy])
    wait_until(lambda: form.hub.rows and form.hub.rows[0]["status"] != "loading", "the recording")
    name = os.path.splitext(os.path.basename(copy))[0]
    item = items_of(form.table)[0]
    require(item.text(0) == "\u25cf " + name, "the name: " + item.text(0))
    require(item.text(4) in ("Ready", "Partial"), "the state: %s" % item_texts(item))
    rows = [item_texts(row) for row in items_of(form.properties.table)]
    require(["File", copy] in rows, "the file: %s" % rows)
    require(any(row[0] == "Complete" for row in rows), "completeness")
    take_picture(form.parent, "properties")

    # Labels, and that what is typed survives a change of the list.
    form.properties.name.setText("Baseline")
    form.properties.tags.setText(" first,, second ")
    form.properties.notes.setPlainText('two\nlines with "quotes"')
    form.show_selected()
    require(form.properties.tags.text() == " first,, second ", "unsaved text")
    form.properties.save.click()
    labels = ask("status", 0)["labels"]
    require(
        labels
        == {"name": "Baseline", "tags": ["first", "second"], "notes": 'two\nlines with "quotes"'},
        "labels: %s" % labels,
    )
    require(not form.properties.save.isEnabled(), "nothing more to save")
    require("Baseline" in items_of(form.table)[0].text(0), "the new name in the list")

    check_mapping(form)
    check_scope(form)
    open_tab(form, form.modules)
    require(form.modules.table.topLevelItemCount() > 0, "modules: " + form.modules.state.text())
    take_picture(form.parent, "modules")
    check_layout(form)

    # A second one, which does not become the active one by itself.
    broken = os.path.join(place, "broken.rxt")
    with open(broken, "wb") as stream:
        stream.write(b"no recording")
    form.import_files([broken])
    wait_until(lambda: items_of(form.table)[1].text(4) == "Failed", "the broken file")
    require(not form.hub.rows[1]["active"], "the first one stays active")
    open_tab(form, form.properties)
    rows = [item_texts(row) for row in items_of(form.properties.table)]
    require(any(row[0] == "Failure" for row in rows), "why it failed: %s" % rows)
    require(form.activate_button.isEnabled() and form.reload_button.isEnabled(), "buttons")
    require(not form.timeline_button.isEnabled(), "it has no timeline")
    take_picture(form.parent, "failed")
    form.detach_button.click()
    require(form.table.topLevelItemCount() == 1, "it is detached")
    require(form.recording.status["labels"]["name"] == "Baseline", "the other one is selected")

    dialog = dialogs.CacheDialog(form.parent)
    require(dialog.table.topLevelItemCount() == 1, "the cache")
    take_picture(dialog, "cache")
    dialog.remove_all.click()
    require(dialog.table.topLevelItemCount() == 0, "an empty cache")
    require(os.path.exists(copy), "the recording stays")
    dialog.deleteLater()
    form.detach_button.click()
    require(form.table.topLevelItemCount() == 0 and form.recording is None, "nothing is attached")
    require(not form.detach_button.isEnabled(), "nothing to detach")

    form.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    QtWidgets.QApplication.processEvents()
    require(form.is_closed, "the window is closed")
    require(ida_kernwin.process_ui_action(view.MANAGER_ACTION), "open it again")
    require(module.manager is not form, "a new window")
    module.manager.Close(ida_kernwin.PluginForm.WCLS_SAVE)


def main():
    check_texts()
    use_window()
    # IDA releases the module of a database that is closed.
    gc.collect()
    for name in (view.MANAGER_ACTION, view.TIMELINE_ACTION, view.HERE_ACTION, view.COPY_ACTION):
        require(not ida_kernwin.unregister_action(name), "an action ends with its module")


run_when_shown(main, "trace-view")
