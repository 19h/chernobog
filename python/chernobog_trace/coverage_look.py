"""How coverage is drawn: what the colors mean, which ones they are, and where."""

import json

import ida_kernwin
import ida_registry
from PySide6 import QtCore, QtGui, QtWidgets

from .coverage import COLORS, blend, legend
from .question import ask

# Where IDA keeps the choices of the user.
KEY, VALUE = "Chernobog", "CoverageLook"
VIEWS = (
    ("disassembly", "Disassembly", "Also in the graph"),
    ("pseudocode", "Pseudocode", "Lines whose instructions are known"),
    ("functions", "Functions", "The list of all functions"),
)
MEMBERS = {"colors": str, "palette": (str, list), "opacity": int, "unobserved": bool, "views": list}


def stored_look():
    """Options for "overlay" that the user has chosen before."""
    try:
        look = json.loads(ida_registry.reg_read_string(VALUE, KEY) or "{}")
    except ValueError:
        return {}
    if not isinstance(look, dict):
        return {}
    return {name: look[name] for name, kind in MEMBERS.items() if isinstance(look.get(name), kind)}


def store_look(look):
    ida_registry.reg_write_string(VALUE, json.dumps({name: look[name] for name in MEMBERS}), KEY)


def background_of(widget):
    """The color behind the text of lists."""
    return widget.palette().color(QtGui.QPalette.ColorRole.Base).name()


def usual_background():
    """The color behind the names of functions, or the usual one when there is no such list."""
    # Its title depends on the version of IDA.
    windows = map(ida_kernwin.find_widget, ("Functions", "Functions window"))
    window = next((window for window in windows if window is not None), None)
    if window is None:
        return background_of(QtWidgets.QApplication)
    widget = ida_kernwin.PluginForm.FormToPyQtWidget(window)
    is_list = isinstance(widget, QtWidgets.QAbstractItemView)
    return background_of(
        widget if is_list else widget.findChild(QtWidgets.QAbstractItemView) or widget
    )


def switch_colors():
    """Hides the colors, or shows the active recording with them. This needs no window."""
    if ask("overlay")["wanted"]:
        return ask("overlay", 0, off=True)
    look = dict(stored_look(), background=usual_background())
    return ask("overlay", 0, coverage={}, **look)


def palette_icon(stops):
    picture = QtGui.QPixmap(48, 12)
    gradient = QtGui.QLinearGradient(0, 0, picture.width(), 0)
    for number, color in enumerate(stops):
        gradient.setColorAt(number / (len(stops) - 1), QtGui.QColor(color))
    painter = QtGui.QPainter(picture)
    painter.fillRect(picture.rect(), gradient)
    painter.end()
    return QtGui.QIcon(picture)


def legend_text(answer, background):
    """The colors with their meanings, for a label."""
    title, entries = legend(answer)
    opacity = answer["look"]["opacity"]
    parts = [title] if title else []
    parts += [
        '<span style="background-color: %s">&nbsp;%s&nbsp;</span>'
        % (blend(color, background, opacity), text.replace(" ", "&nbsp;"))
        for text, color in entries
    ]
    return " ".join(parts)


class LookBar(QtWidgets.QWidget):
    """Everything about the colors except for the coverage itself."""

    changed = QtCore.Signal()

    def __init__(self):
        super().__init__()
        self.colors = QtWidgets.QComboBox()
        for name, text in COLORS:
            self.colors.addItem(text, name)
        self.colors.activated.connect(lambda _index: self.change())
        self.palettes = QtWidgets.QComboBox()
        self.palettes.setIconSize(QtCore.QSize(48, 12))
        self.palettes.setToolTip("All of them get brighter, for people who do not see all colors")
        self.palettes.activated.connect(self.choose_palette)
        # The colors of the user, from the least to the greatest number.
        self.own = None
        self.last = 0
        self.opacity = QtWidgets.QSpinBox()
        self.opacity.setRange(0, 95)
        self.opacity.setSingleStep(5)
        self.opacity.setSpecialValueText("Automatic")
        self.opacity.setSuffix(" %")
        self.opacity.setKeyboardTracking(False)
        self.opacity.setToolTip("How much the colors cover the background")
        self.opacity.valueChanged.connect(lambda _value: self.change())
        self.unobserved = QtWidgets.QCheckBox("Color other code")
        self.unobserved.setToolTip("Code that was not observed. It can still run another time.")
        self.unobserved.clicked.connect(lambda _checked: self.change())
        self.views = {}
        row = QtWidgets.QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(QtWidgets.QLabel("Colors show"))
        row.addWidget(self.colors)
        row.addWidget(self.palettes)
        row.addWidget(self.unobserved)
        row.addWidget(QtWidgets.QLabel("Opacity"))
        row.addWidget(self.opacity)
        row.addStretch(1)
        row.addWidget(QtWidgets.QLabel("In"))
        for name, text, tip in VIEWS:
            box = self.views[name] = QtWidgets.QCheckBox(text)
            box.setToolTip(tip)
            box.clicked.connect(lambda _checked: self.change())
            row.addWidget(box)

    def show_look(self, look, chosen):
        """`look` is the one of the plugin. What the user has chosen comes first."""
        wanted = dict(look, opacity=0 if look["automatic"] else look["opacity"])
        wanted.update(chosen)
        blocker = QtCore.QSignalBlocker(self.opacity)
        self.opacity.setValue(wanted["opacity"])
        blocker.unblock()
        self.colors.setCurrentIndex(max(self.colors.findData(wanted["colors"]), 0))
        self.unobserved.setChecked(wanted["unobserved"])
        for name, box in self.views.items():
            box.setChecked(name in wanted["views"])
        # A palette without a name is one of the user.
        palette = wanted["palette"] or look["stops"]
        self.own = palette if isinstance(palette, list) and len(palette) > 1 else None
        self.fill_palettes(look["palettes"], palette)
        self.update_widgets()

    def fill_palettes(self, palettes, chosen):
        self.palettes.clear()
        for name, stops in palettes.items():
            self.palettes.addItem(palette_icon(stops), name.capitalize(), name)
        if self.own:
            self.palettes.addItem(palette_icon(self.own), "Own colors", self.own)
        self.palettes.addItem("Choose colors…")
        self.known = palettes
        at = self.palettes.count() - 2 if self.own else self.palettes.findData(chosen)
        self.last = max(at, 0)
        self.palettes.setCurrentIndex(self.last)

    def choose_palette(self, at):
        if at < self.palettes.count() - 1:
            self.last = at
            self.change()
            return
        self.palettes.setCurrentIndex(self.last)
        colors = []
        for title in ("Color of the least number", "Color of the greatest number"):
            color = QtWidgets.QColorDialog.getColor(parent=self, title=title)
            if not color.isValid():
                return
            colors.append(color.name())
        self.use_own(colors)

    def use_own(self, colors):
        self.own = colors
        self.fill_palettes(self.known, colors)
        self.change()

    def allow_order(self, is_possible):
        """The events of several recordings have no order."""
        at = self.colors.findData("first")
        self.colors.model().item(at).setEnabled(is_possible)
        if not is_possible and self.colors.currentIndex() == at:
            self.colors.setCurrentIndex(self.colors.findData("frequency"))
            self.update_widgets()

    def update_widgets(self):
        is_scale = self.colors.currentData() != "observed"
        self.palettes.setVisible(is_scale)
        self.unobserved.setVisible(not is_scale)

    def change(self):
        # Colors that hardly anybody can see are not possible.
        if 0 < self.opacity.value() < 5:
            blocker = QtCore.QSignalBlocker(self.opacity)
            self.opacity.setValue(5)
            blocker.unblock()
        self.update_widgets()
        store_look(self.look())
        self.changed.emit()

    def look(self):
        """Options for "overlay"."""
        return {
            "colors": self.colors.currentData(),
            "palette": self.palettes.itemData(self.last),
            "opacity": self.opacity.value(),
            "unobserved": self.unobserved.isChecked(),
            "views": [name for name, box in self.views.items() if box.isChecked()],
        }
