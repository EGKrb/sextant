"""The comparison of two versions of a program in the window: the functions matched (changed first), removed and
added; for the function chosen, its instructions side by side, both graphs with the blocks coloured, and the
decompiled C diff."""
from __future__ import annotations

import html
import os

from PySide6.QtCore import QObject, QThread, Qt, Signal, Slot
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (QAbstractItemView, QFileDialog, QHBoxLayout, QLabel, QMainWindow, QMessageBox,
                               QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QTabWidget, QTextEdit,
                               QVBoxLayout, QWidget)

from .views import GraphView, Table, mono

KIND_COLORS = {"changed": "#fff3c4", "added": "#d9f5dd", "removed": "#fde0e0"}
BLOCK_COLORS = {"same": "#ffffff", "changed": "#fff3c4", "added": "#d9f5dd", "removed": "#fde0e0"}


class _Worker(QObject):
    done = Signal(object, object)          # Diff, error
    progress = Signal(str)

    @Slot(object, str, bool)
    def run(self, program, other_path, other_is_newer):
        from .. import diff
        from ..program import Program
        try:
            self.progress.emit(f"opening {other_path}...")
            other = Program.open(other_path)
            old, new = (program, other) if other_is_newer else (other, program)
            d = diff.compare(old, new, self.progress.emit)
            self.done.emit(d, None)
        except Exception as e:
            self.done.emit(None, str(e))


class DiffWindow(QMainWindow):
    """the comparison; `main` is the window of the program the comparison started from"""
    _run = Signal(object, str, bool)

    def __init__(self, main, other_path: str, other_is_newer: bool):
        super().__init__(main)
        self.main = main
        self.d = None
        self.current_is_old = other_is_newer
        self.setWindowTitle(f"Comparison with {os.path.basename(other_path)}")
        self.resize(1400, 900)
        self.summary = QLabel("comparing...")
        self.table = Table(["Status", "Similarity", "Old", "Old name", "New", "New name", "Matched by", "Blocks"])
        self.table.activated.connect(self._show)
        self.table.view.selectionModel().currentRowChanged.connect(
            lambda cur, prev: self._show(self.table.proxy.data(cur, Qt.UserRole + 1)) if cur.isValid() else None)
        self.insns = QTableWidget(0, 4)
        self.insns.setHorizontalHeaderLabels(["Old", "", "New", ""])
        self.insns.setFont(mono(9))
        self.insns.verticalHeader().hide()
        self.insns.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.insns.setShowGrid(False)
        self.insns.horizontalHeader().setStretchLastSection(True)
        self.old_graph = GraphView(main.program)
        self.new_graph = GraphView(main.program)
        graphs = QSplitter(Qt.Horizontal)
        graphs.addWidget(self.old_graph)
        graphs.addWidget(self.new_graph)
        self.c = QTextEdit(readOnly=True)
        self.c.setFont(mono(9))
        self.tabs = QTabWidget()
        self.tabs.addTab(self.insns, "Instructions")
        self.tabs.addTab(graphs, "Graphs")
        self.tabs.addTab(self.c, "Pseudocode")
        self.tabs.currentChanged.connect(lambda _: self._show(self.selected))
        report = QPushButton("HTML report...")
        report.clicked.connect(self.save_report)
        self.port = QPushButton("Names to the new version")
        self.port.setToolTip("give the new version's functions the old version's names, comments and prototypes")
        self.port.clicked.connect(self.port_names)
        bar = QHBoxLayout()
        bar.addWidget(self.summary, 1)
        bar.addWidget(report)
        bar.addWidget(self.port)
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.tabs)
        split.setSizes([350, 550])
        central = QWidget()
        lay = QVBoxLayout(central)
        lay.addLayout(bar)
        lay.addWidget(split, 1)
        self.setCentralWidget(central)
        self.selected = None
        self.thread = QThread(self)
        self.worker = _Worker()
        self.worker.moveToThread(self.thread)
        self._run.connect(self.worker.run)
        self.worker.progress.connect(self.summary.setText)
        self.worker.done.connect(self._done)
        self.thread.start()
        self._run.emit(main.program, other_path, other_is_newer)

    # ------------------------------------------------------------------------------------------ results ---
    @Slot(object, object)
    def _done(self, d, error):
        self.thread.quit()
        if error:
            self.summary.setText(f"the comparison failed: {error}")
            return
        self.d = d
        s = d.summary()
        self.summary.setText(f"similarity {s['similarity']:.1%} - {s['identical']} identical, {s['changed']} changed, "
                             f"{s['removed']} removed, {s['added']} added "
                             f"({s['old functions']} / {s['new functions']} functions)")
        rows = []
        for m in d.changed():
            rows.append((("m", m.old), ["changed", f"{m.similarity:.0%}", f"{m.old:X}", m.old_name, f"{m.new:X}",
                                         m.new_name, m.stage,
                                         f"{d.old_info[m.old].blocks} > {d.new_info[m.new].blocks}"]))
        for a in d.removed:
            rows.append((("o", a), ["removed", "", f"{a:X}", d.old_info[a].name, "", "", "", str(d.old_info[a].blocks)]))
        for a in d.added:
            rows.append((("n", a), ["added", "", "", "", f"{a:X}", d.new_info[a].name, "", str(d.new_info[a].blocks)]))
        for m in sorted(d.identical(), key=lambda m: m.old):
            rows.append((("m", m.old), ["identical", "100%", f"{m.old:X}", m.old_name, f"{m.new:X}", m.new_name,
                                         m.stage, str(d.old_info[m.old].blocks)]))
        self._keys = {i: k for i, (k, _) in enumerate(rows)}
        self.table.set_rows([(i, cells) for i, (_, cells) in enumerate(rows)])
        self.table.keep_order()
        for r in range(self.table.model_.rowCount()):
            kind = self.table.model_.item(r, 0).text()
            color = KIND_COLORS.get(kind)
            if color:
                for c in range(self.table.model_.columnCount()):
                    self.table.model_.item(r, c).setBackground(QBrush(QColor(color)))
        if rows:
            self._show(0)

    def _show(self, index):
        if self.d is None or index is None:
            return
        self.selected = index
        kind, address = self._keys[int(index)]
        d = self.d
        tab = self.tabs.currentIndex()
        if kind != "m":
            program = d.old_program if kind == "o" else d.new_program
            self.insns.setRowCount(0)
            f = program.analysis.functions.get(address)
            (self.old_graph if kind == "o" else self.new_graph).program = program
            (self.old_graph if kind == "o" else self.new_graph).show_function(f)
            (self.new_graph if kind == "o" else self.old_graph).show_function(None)
            self.c.setPlainText("(only in the " + ("old" if kind == "o" else "new") + " version)")
            self._jump(kind, address)
            return
        m = d.by_old(address)
        self._jump("m", m)
        if tab == 0:
            rows = d.instruction_diff(m)
            self.insns.setRowCount(len(rows))
            for r, (k, o, n, oa, na) in enumerate(rows):
                cells = ["" if oa is None else f"{oa:x}", o or "", "" if na is None else f"{na:x}", n or ""]
                for c, text in enumerate(cells):
                    it = QTableWidgetItem(text)
                    if k != "same":
                        it.setBackground(QBrush(QColor(KIND_COLORS[k])))
                    self.insns.setItem(r, c, it)
            self.insns.resizeColumnsToContents()
            self.insns.resizeRowsToContents()
        elif tab == 1:
            ostate, nstate = d.block_diff(m)
            self.old_graph.program = d.old_program
            self.new_graph.program = d.new_program
            self.old_graph.show_function(d.old_program.analysis.functions[m.old],
                                         block_colors={b: BLOCK_COLORS[s] for b, s in ostate.items()})
            self.new_graph.show_function(d.new_program.analysis.functions[m.new],
                                         block_colors={b: BLOCK_COLORS[s] for b, s in nstate.items()})
        else:
            try:
                lines = d.c_diff(m)
            except Exception as e:
                lines = [f"(the decompiler failed: {e})"]
            parts = []
            for line in lines or ["(the decompiled C is the same)"]:
                color = "#d9f5dd" if line.startswith("+") and not line.startswith("+++") else \
                    "#fde0e0" if line.startswith("-") and not line.startswith("---") else None
                text = html.escape(line) or "&nbsp;"
                parts.append(f"<div style='background:{color}'>{text}</div>" if color else f"<div>{text}</div>")
            self.c.setHtml("<pre style='font-family:Consolas,monospace'>" + "".join(parts) + "</pre>")

    def _jump(self, kind, what):
        """the main window follows on its own program's side"""
        if kind == "m":
            address = what.old if self.current_is_old else what.new
        elif (kind == "o") == self.current_is_old:
            address = what
        else:
            return
        self.main.jump(address)

    # ---------------------------------------------------------------------------------------- actions ---
    def save_report(self):
        if self.d is None:
            return
        from .. import diff
        path, _ = QFileDialog.getSaveFileName(self, "HTML report", "diff.html", "HTML (*.html)")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(diff.html_report(self.d, progress=self.summary.setText))
        self.summary.setText(f"report written: {path}")

    def port_names(self):
        if self.d is None:
            return
        n = self.d.port_names()
        QMessageBox.information(self, "Names", f"{n} function(s) of the new version got names, comments or "
                                               "prototypes from the old one.")
        if not self.current_is_old:
            self.main.refresh()

    def closeEvent(self, e):
        self.thread.quit()
        self.thread.wait(2000)
        super().closeEvent(e)
