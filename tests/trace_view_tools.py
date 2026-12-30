"""What the probes for windows about recordings have in common.

IDA runs a probe as a script, whose directory it can import from. CHERNOBOG_VIEW_MODULE
is the file of the companion. With CHERNOBOG_VIEW_PICTURES, pictures of windows are
stored there.
"""

import importlib.util
import os
import sys
import time
import traceback

import ida_auto
import ida_kernwin
import ida_loader
import ida_pro
from PySide6 import QtCore, QtGui, QtWidgets

sys.dont_write_bytecode = True

module_file = os.environ["CHERNOBOG_VIEW_MODULE"]
# As IDA does it for plugins.
sys.path.append(os.path.dirname(module_file))
spec = importlib.util.spec_from_file_location("trace_view", module_file)
view = importlib.util.module_from_spec(spec)
spec.loader.exec_module(view)

pictures = os.environ.get("CHERNOBOG_VIEW_PICTURES")
recording = os.environ["CHERNOBOG_TRACE_PROBE"]
# Files of this run.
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


def wait(milliseconds):
    end = time.monotonic() + milliseconds / 1000
    while time.monotonic() < end:
        QtWidgets.QApplication.processEvents(QtCore.QEventLoop.ProcessEventsFlag.AllEvents, 20)


def click(widget, point, button=QtCore.Qt.MouseButton.LeftButton):
    for kind in (QtCore.QEvent.Type.MouseButtonPress, QtCore.QEvent.Type.MouseButtonRelease):
        event = QtGui.QMouseEvent(
            kind,
            QtCore.QPointF(point),
            QtCore.QPointF(widget.mapToGlobal(point)),
            button,
            button,
            QtCore.Qt.KeyboardModifier.NoModifier,
        )
        QtWidgets.QApplication.sendEvent(widget, event)


def take_picture(widget, name):
    QtWidgets.QApplication.processEvents()
    if pictures:
        os.makedirs(pictures, exist_ok=True)
        widget.grab().save(os.path.join(pictures, name + ".png"))


def check_buttons(parent):
    """Every button shows its whole text."""
    for button in parent.findChildren(QtWidgets.QPushButton):
        if button.isVisible():
            width = button.fontMetrics().horizontalAdvance(button.text())
            require(button.width() > width, "a button is too narrow: " + button.text())


def check_apart(parent, parts):
    """No part of a window is outside of it or covers another one."""
    areas = [
        QtCore.QRect(part.mapTo(parent, QtCore.QPoint(0, 0)), part.size())
        for part in parts
        if part.isVisible()
    ]
    for number, area in enumerate(areas):
        require(parent.rect().contains(area), "a part is outside of the window")
        for other in areas[:number]:
            require(not area.intersects(other), "parts overlap")


def check_beside_code(parent):
    """A window that leads to code does not cover it, and the code does not cover the window."""
    code = ida_kernwin.PluginForm.FormToPyQtWidget(ida_kernwin.find_widget("IDA View-A"))
    require(parent.isVisible() and code.isVisible(), "one window covers the other one")


def run(main, name):
    code = 1
    try:
        ida_auto.auto_wait()
        require(ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]), "no plugin")
        main()
        print("[chernobog][%s] PASS" % name)
        code = 0
    except BaseException:  # noqa: BLE001 - the log must show every failure
        traceback.print_exc()
        print("[chernobog][%s] FAIL" % name)
    ida_pro.qexit(code)


def run_when_shown(main, name):
    """IDA shows its main window after the script."""
    if any(window.isVisible() for window in QtWidgets.QApplication.topLevelWidgets()):
        run(main, name)
    else:
        QtCore.QTimer.singleShot(200, lambda: run_when_shown(main, name))
