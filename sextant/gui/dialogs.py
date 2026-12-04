"""Dialogs: go to, cross-references, search."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QInputDialog, QLabel, QLineEdit, QTableWidget,
                               QTableWidgetItem, QVBoxLayout)

from .views import mono, resolve


def ask_address(parent, program, title="Jump to address", text="Address or name:") -> int | None:
    value, ok = QInputDialog.getText(parent, title, text)
    if not ok or not value.strip():
        return None
    a = resolve(program, value.strip())
    if a is None:
        try:
            a = int(value.strip().removeprefix("0x"), 16)
        except ValueError:
            return None
    return a


class XrefsDialog(QDialog):
    """the references to an address; choosing one jumps there"""

    def __init__(self, parent, program, address: int):
        super().__init__(parent)
        self.setWindowTitle(f"xrefs to {program.name_of(address) or hex(address)}")
        self.chosen = None
        refs = program.xrefs_to(address)
        table = QTableWidget(len(refs), 4)
        table.setHorizontalHeaderLabels(["Direction", "Type", "Address", "Text"])
        table.setFont(mono(9))
        table.verticalHeader().hide()
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectRows)
        for i, (frm, kind) in enumerate(refs):
            insn = program.instruction(frm)
            cells = ["Up" if frm < address else "Down", kind, program.describe(frm),
                     f"{insn.mnemonic} {program.listing().operands(insn)}" if insn else ""]
            for j, c in enumerate(cells):
                it = QTableWidgetItem(c)
                it.setData(Qt.UserRole, frm)
                table.setItem(i, j, it)
        table.resizeColumnsToContents()
        table.horizontalHeader().setStretchLastSection(True)
        table.doubleClicked.connect(lambda idx: self._choose(table.item(idx.row(), 0).data(Qt.UserRole)))
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"{len(refs)} reference(s)"))
        lay.addWidget(table)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(lambda: self._choose(table.item(table.currentRow(), 0).data(Qt.UserRole))
                                 if table.currentRow() >= 0 else self.reject())
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)
        self.resize(720, 360)

    def _choose(self, address):
        self.chosen = address
        self.accept()


def ask_text(parent, title, label, value="") -> str | None:
    text, ok = QInputDialog.getText(parent, title, label, QLineEdit.Normal, value)
    return text if ok else None
