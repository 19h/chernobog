"""Use the trace manager in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, at best in several processes. CHERNOBOG_VIEW_MODULE is the file of the
companion. With CHERNOBOG_VIEW_PICTURES, pictures of the window are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_view_probe.py
"""

import gc
import importlib.util
import os
import shutil
import sys
import time
import traceback

import ida_auto
import ida_kernwin
import ida_loader
import ida_pro
from PySide6 import QtCore, QtWidgets

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("trace_view", os.environ["CHERNOBOG_VIEW_MODULE"])
view = importlib.util.module_from_spec(spec)
spec.loader.exec_module(view)
pictures = os.environ.get("CHERNOBOG_VIEW_PICTURES")
place = os.path.join(os.path.dirname(os.environ["IDAUSR"].rstrip("/\\")), "trace-view")
os.environ["CHERNOBOG_TRACE_CACHE"] = os.path.join(place, "cache")
os.environ["CHERNOBOG_TRACE_WORKSPACE"] = os.path.join(place, "traces.sqlite")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def wait_until(condition, message):
    end = time.monotonic() + 30
    while not condition():
        require(time.monotonic() < end, "still waiting: " + message)
        QtWidgets.QApplication.processEvents(QtCore.QEventLoop.ProcessEventsFlag.AllEvents, 50)


def take_picture(widget, name):
    QtWidgets.QApplication.processEvents()
    if pictures:
        os.makedirs(pictures, exist_ok=True)
        widget.grab().save(os.path.join(pictures, name + ".png"))


def texts(item):
    return [item.text(column) for column in range(item.columnCount())]


def open_tab(form, tab):
    form.tabs.setCurrentWidget(tab)
    QtWidgets.QApplication.processEvents()


def check_texts():
    """What needs no window."""
    require(view.size_text(1023) == "1023 bytes", "small sizes")
    require(view.size_text(3 << 20) == "3.0 MiB", "large sizes")
    row = {"status": "loading", "file": "present", "progress": {"done": 1, "total": 3}}
    require(view.status_text(row) == "Loading 33%", "progress")
    row = {"status": "ready", "file": "missing", "progress": None}
    require(view.status_text(row) == "Ready, file missing", "a missing file")
    windows = [
        {"window": 1, "lane": 0, "instructions": 5, "first": 10, "last": 14},
        {"window": 0, "lane": 0, "instructions": 2, "first": 3, "last": 4},
        {"window": 1, "lane": 1, "instructions": 1, "first": 8, "last": 8},
    ]
    joined = view.join_windows(windows)
    require(
        [(row["window"], row["instructions"], row["first"], row["last"]) for row in joined]
        == [(0, 2, 3, 4), (1, 6, 8, 14)],
        "windows of several processes: %s" % joined,
    )
    space = {"space": 4, "process": None}
    require(view.space_name(space) == "Address space 4", "a machine has no known processes")


def check_mapping(form):
    """Each process is chosen on its own, then all of them."""
    tab = form.mapping
    open_tab(form, tab)
    take_picture(form.parent, "mapping")
    items = view.items_of(tab.spaces)
    require(len(items) == len(form.recording.status["program"]["spaces"]), "the processes")
    if len(items) > 1:
        require("Ambiguous" in tab.state.text(), "a choice is necessary: " + tab.state.text())
        require(not tab.use_spaces.isEnabled(), "nothing is checked")
        items[1].setCheckState(0, view.CHECKED)
        wanted = [items[1].data(0, view.ROLE)]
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
    require(view.items_of(form.table)[0].text(5) == "Verified", "the list shows the mapping")
    tab.address.setText("nonsense")
    tab.use_address.click()
    require("base" in form.message.text(), "a wrong address: " + form.message.text())
    tab.address.setText("")


def check_scope(form):
    tab = form.scope
    open_tab(form, tab)
    items = view.items_of(tab.contexts)
    require(len(items) > 1 and tab.contexts.currentItem() is items[0], "all threads")
    take_picture(form.parent, "scope")
    everything = view.ask("events", 0, count=True)["count"]
    tab.contexts.setCurrentItem(items[1])
    tab.first.setText("5")
    tab.findChildren(QtWidgets.QPushButton)[0].click()
    require(view.ask("events", 0, count=True)["count"] < everything, "a smaller part")
    scope = form.recording.status["scope"]
    require(scope["events"].startswith("5:") and "context" in scope, "the scope: %s" % scope)
    require(tab.contexts.currentItem() is not view.items_of(tab.contexts)[0], "the thread is shown")
    require("part" in tab.state.text() and tab.first.text() == "5", "the part is shown")
    tab.findChildren(QtWidgets.QPushButton)[1].click()
    require(view.ask("events", 0, count=True)["count"] == everything, "everything again")


def check_layout(form):
    """Nothing overlaps, and every button shows its whole text."""
    for index in range(form.tabs.count()):
        open_tab(form, form.tabs.widget(index))
        for button in form.parent.findChildren(QtWidgets.QPushButton):
            if button.isVisible():
                width = button.fontMetrics().horizontalAdvance(button.text())
                require(button.width() > width, "a button is too narrow: " + button.text())
        parts = [form.table, form.tabs, form.message]
        areas = [
            QtCore.QRect(part.mapTo(form.parent, QtCore.QPoint(0, 0)), part.size())
            for part in parts
            if part.isVisible()
        ]
        for number, area in enumerate(areas):
            require(form.parent.rect().contains(area), "a part is outside of the window")
            for other in areas[:number]:
                require(not area.intersects(other), "parts overlap")
        tab = form.tabs.currentWidget()
        for table in tab.findChildren(QtWidgets.QTreeWidget):
            require(table.height() > 100, "a table is too small in " + type(tab).__name__)


def use_window(recording):
    module = view.TraceModule()
    require(module.is_registered, "the action")
    require(ida_kernwin.process_ui_action(view.ACTION), "the action does not work")
    form = module.form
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
    wait_until(lambda: form.rows and form.rows[0]["status"] != "loading", "the recording")
    name = os.path.splitext(os.path.basename(copy))[0]
    item = view.items_of(form.table)[0]
    require(item.text(0) == "\u25cf " + name, "the name: " + item.text(0))
    require(item.text(4) in ("Ready", "Partial"), "the state: %s" % texts(item))
    rows = [texts(row) for row in view.items_of(form.properties.table)]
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
    labels = view.ask("status", 0)["labels"]
    require(
        labels
        == {"name": "Baseline", "tags": ["first", "second"], "notes": 'two\nlines with "quotes"'},
        "labels: %s" % labels,
    )
    require(not form.properties.save.isEnabled(), "nothing more to save")
    require("Baseline" in view.items_of(form.table)[0].text(0), "the new name in the list")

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
    wait_until(lambda: view.items_of(form.table)[1].text(4) == "Failed", "the broken file")
    require(not form.rows[1]["active"], "the first one stays active")
    open_tab(form, form.properties)
    rows = [texts(row) for row in view.items_of(form.properties.table)]
    require(any(row[0] == "Failure" for row in rows), "why it failed: %s" % rows)
    require(form.activate_button.isEnabled() and form.reload_button.isEnabled(), "buttons")
    take_picture(form.parent, "failed")
    form.detach_button.click()
    require(form.table.topLevelItemCount() == 1, "it is detached")
    require(form.recording.status["labels"]["name"] == "Baseline", "the other one is selected")

    dialog = view.CacheDialog(form.parent)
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
    require(ida_kernwin.process_ui_action(view.ACTION), "open it again")
    require(module.form is not form, "a new window")
    module.form.Close(ida_kernwin.PluginForm.WCLS_SAVE)


def main():
    ida_auto.auto_wait()
    require(ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]), "no plugin")
    check_texts()
    use_window(os.environ["CHERNOBOG_TRACE_PROBE"])
    # IDA releases the module of a database that is closed.
    gc.collect()
    require(not ida_kernwin.unregister_action(view.ACTION), "the action ends with its module")
    print("[chernobog][trace-view] PASS")


def run():
    code = 1
    try:
        main()
        code = 0
    except BaseException:  # noqa: BLE001 - the log must show every failure
        traceback.print_exc()
        print("[chernobog][trace-view] FAIL")
    ida_pro.qexit(code)


def run_when_shown():
    if any(window.isVisible() for window in QtWidgets.QApplication.topLevelWidgets()):
        run()
    else:
        QtCore.QTimer.singleShot(200, run_when_shown)


# IDA shows its main window after the script.
QtCore.QTimer.singleShot(200, run_when_shown)
