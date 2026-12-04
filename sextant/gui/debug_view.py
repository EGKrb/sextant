"""The debugger in the window: a thread that runs the process, the registers, stack, modules and threads panels,
and the marks in the listing (breakpoints in red, the current instruction in green).

Addresses in the listing are the file's (its image base); the process may be loaded elsewhere (ASLR): the
difference is applied both ways.
"""
from __future__ import annotations

import os
import subprocess

from PySide6.QtCore import QObject, QThread, Qt, Signal, Slot
from PySide6.QtWidgets import QInputDialog, QMessageBox

from .views import Table

BREAKPOINT_COLOR = "#f4b6b6"
IP_COLOR = "#b9e6b0"
IP_ON_BREAKPOINT = "#e6d28a"


class _Worker(QObject):
    """owns the debugging loop: every call that waits for the process runs in this thread"""
    stopped = Signal(object)          # Event
    failed = Signal(str)
    log = Signal(str)

    def __init__(self):
        super().__init__()
        self.dbg = None
        self.delta = 0           # process address - file address

    @Slot(str, list, list, object)
    def start(self, path, args, breakpoints, how):
        """how: {"mode": "windows" | "wsl" | "qemu" | "remote", "file_base", "language", "entry", ...}"""
        try:
            mode = how["mode"]
            if mode == "windows":
                from ..debugger import Debugger
                self.dbg = Debugger.launch(path, args)
                self.delta = self.dbg.base - how["file_base"]          # where the system loaded it (ASLR)
            else:
                from ..remote import RemoteDebugger
                if mode == "wsl":
                    self.dbg = RemoteDebugger.launch_wsl(path, args, language=how["language"], entry=how["entry"])
                elif mode == "qemu":
                    self.dbg = RemoteDebugger.launch_qemu(how["qemu"], path, args, language=how["language"],
                                                          entry=how["entry"])
                else:
                    self.dbg = RemoteDebugger.connect(how["host"], how["port"], how["language"], path=path,
                                                      entry=how["entry"])
                self.delta = self.dbg.base
            self.dbg.on_event = self.log.emit
            delta = self.delta
            for address, kind, size in breakpoints:
                self.dbg.add_breakpoint(address + delta, hardware=None if kind == "sw" else kind, size=size)
            self.stopped.emit(self.dbg.last)
        except Exception as e:
            self.failed.emit(str(e))

    @Slot(int, list)
    def attach(self, pid, breakpoints):
        from ..debugger import Debugger
        try:
            self.dbg = Debugger.attach(pid)
            self.delta = 0
            self.dbg.on_event = self.log.emit
            for address, kind, size in breakpoints:
                self.dbg.add_breakpoint(address, hardware=None if kind == "sw" else kind, size=size)
            self.stopped.emit(self.dbg.last)
        except Exception as e:
            self.failed.emit(str(e))

    @Slot(str, object)
    def command(self, what, arg):
        d = self.dbg
        if d is None:
            return
        try:
            if what == "cont":
                ev = d.cont()
            elif what == "into":
                ev = d.step_into()
            elif what == "over":
                ev = d.step_over()
            elif what == "to":
                ev = d.run_to(arg)
            elif what == "kill":
                d.kill()
                from ..debugger import Event
                ev = Event("exited", code=d.exit_code or 0)
            elif what == "detach":
                d.detach()
                self.log.emit("detached")
                self.dbg = None
                self.stopped.emit(None)
                return
            else:
                return
            self.stopped.emit(ev)
        except Exception as e:
            self.failed.emit(str(e))


class DebugController(QObject):
    _start = Signal(str, list, list, object)
    _attach = Signal(int, list)
    _command = Signal(str, object)

    def __init__(self, window):
        super().__init__(window)
        self.w = window
        self.thread = QThread()
        self.worker = _Worker()
        self.worker.moveToThread(self.thread)
        self._start.connect(self.worker.start)
        self._attach.connect(self.worker.attach)
        self._command.connect(self.worker.command)
        self.worker.stopped.connect(self._stopped)
        self.worker.failed.connect(self._failed)
        self.worker.log.connect(lambda t: self.w.console.log(t))
        self.thread.start()
        self.running = False
        self.args: list[str] = []
        self.registers = Table(["Register", "Value", "Points to"])
        self.stack = Table(["Address", "Value", "Points to"])
        self.modules = Table(["Base", "Size", "Module"])
        self.threads = Table(["Thread", "IP", "Where"])
        for t in (self.registers, self.stack, self.modules, self.threads):
            t.activated.connect(self._follow)
        self.registers.keep_order()
        self.stack.keep_order()
        self.registers.view.doubleClicked.disconnect()
        self.registers.view.doubleClicked.connect(self._edit_register)

    # --------------------------------------------------------------------------------------- state ---
    @property
    def dbg(self):
        return self.worker.dbg

    @property
    def active(self) -> bool:
        return self.dbg is not None and not self.dbg.exited

    def delta(self) -> int:
        """process address - file address of the main module"""
        return self.worker.delta if self.dbg else 0

    def to_file(self, address: int) -> int | None:
        p = self.w.program
        a = address - self.delta()
        return a if p and p.binary.is_mapped(a) else None

    def describe(self, value: int) -> str:
        d = self.dbg
        a = self.to_file(value)
        if a is not None:
            return self.w.program.describe(a) or f"{a:#x}"
        m = d.module_at(value) if d else None
        return f"{m.name}+{value - m.base:x}" if m else ""

    # ------------------------------------------------------------------------------------ commands ---
    def start(self):
        w = self.w
        p = w.program
        if not p:
            return
        if self.active:
            return self.command("cont")
        b = p.binary
        how = {"file_base": b.base, "language": b.language,
               "entry": b.entries[0][0] if b.entries else None}
        if b.format == "PE":
            if b.path.lower().endswith(".dll"):
                QMessageBox.information(w, "Debugger", "Start the program that loads this DLL, then attach to it.")
                return
            how["mode"] = "windows"
        elif b.format == "ELF":
            from ..remote import find_qemu, wsl_available
            qemu = find_qemu(b.language)
            native = b.language.startswith("x86:LE:64") or b.language.startswith("x86:LE:32")
            if native and wsl_available():
                how["mode"] = "wsl"
            elif qemu:
                how.update(mode="qemu", qemu=qemu)
            else:
                return self.remote()
        else:
            return self.remote()
        self.running = True
        self._update_actions()
        w.console.log(f"starting {b.path} {subprocess.list2cmdline(self.args)} ({how['mode']})")
        self._start.emit(b.path, self.args, self._project_breakpoints(0), how)

    def remote(self):
        """debug through a GDB server already listening (gdbserver, QEMU -g, a board's stub)"""
        w = self.w
        p = w.program
        if not p or self.active:
            return
        text, ok = QInputDialog.getText(w, "Remote debugging", "GDB server (host:port):", text=self._last_remote)
        if not ok or ":" not in text:
            return
        self._last_remote = text
        host, port = text.rsplit(":", 1)
        b = p.binary
        how = {"mode": "remote", "host": host or "localhost", "port": int(port), "file_base": b.base,
               "language": b.language, "entry": b.entries[0][0] if b.entries else None}
        self.running = True
        self._update_actions()
        w.console.log(f"connecting to {text}")
        self._start.emit(b.path, self.args, self._project_breakpoints(0), how)

    _last_remote = "localhost:1234"

    def attach(self):
        w = self.w
        if not w.program or self.active:
            return
        pid, ok = QInputDialog.getInt(w, "Attach", "Process id:", 0, 0, 2 ** 31 - 1)
        if not ok:
            return
        self.running = True
        self._update_actions()
        self._attach.emit(pid, [])

    def set_arguments(self):
        text, ok = QInputDialog.getText(self.w, "Arguments", "Command line arguments:",
                                        text=subprocess.list2cmdline(self.args))
        if ok:
            import shlex
            self.args = shlex.split(text, posix=False)

    def command(self, what: str, arg=None):
        if not self.active or self.running:
            return
        self.running = True
        self._update_actions()
        self.w.set_debug_marks(None)
        self._command.emit(what, arg)

    def run_to_cursor(self):
        a = self.w.current
        if a is not None:
            self.command("to", a + self.delta())

    def pause(self):
        if self.active and self.running:
            self.dbg.pause()

    def terminate(self):
        if not self.active:
            return
        if self.running:
            self.dbg.kill()          # the waiting call returns with the exit
        else:
            self.command("kill")

    def detach(self):
        if self.active and not self.running and self.dbg.attached:
            self.command("detach")

    def _project_breakpoints(self, delta):
        return [(a + delta, k, n) for a, (k, n) in self.w.program.breakpoints().items()]

    def toggle_breakpoint(self, kind: str = "sw", size: int = 1):
        w = self.w
        p = w.program
        a = w.current
        if not p or a is None:
            return
        if a in p.breakpoints():
            p.set_breakpoint(a, None)
            if self.active:
                self.dbg.remove_breakpoint(a + self.delta())
        else:
            p.set_breakpoint(a, kind, size)
            if self.active:
                try:
                    self.dbg.add_breakpoint(a + self.delta(), hardware=None if kind == "sw" else kind, size=size)
                except Exception as e:
                    w.console.log(f"breakpoint: {e}")
        w.set_debug_marks(self._ip_file())

    def hardware_breakpoint(self):
        kinds = ["execute", "write", "read/write"]
        kind, ok = QInputDialog.getItem(self.w, "Hardware breakpoint", "Break on:", kinds, 0, False)
        if not ok:
            return
        size = 1
        if kind != "execute":
            size, ok = QInputDialog.getItem(self.w, "Hardware breakpoint", "Size:", ["1", "2", "4", "8"], 2, False)
            if not ok:
                return
            size = int(size)
        self.toggle_breakpoint({"execute": "x", "write": "w", "read/write": "rw"}[kind], size)

    # ---------------------------------------------------------------------------------------- stops ---
    def _ip_file(self):
        if not self.active or self.running:
            return None
        try:
            return self.to_file(self.dbg.ip())
        except Exception:
            return None

    @Slot(object)
    def _stopped(self, ev):
        self.running = False
        self._update_actions()
        w = self.w
        if ev is None or self.dbg is None or self.dbg.exited:
            if ev is not None:
                w.status.setText(str(ev))
            w.set_debug_marks(None)
            self._clear()
            return
        d = self.dbg
        ip = d.ip()
        where = self.describe(ip)
        w.console.log(f"{ev}  {where}")
        self._fill(ip)
        a = self.to_file(ip)
        w.set_debug_marks(a)
        if a is not None:
            w.jump(a)
            if w.tabs.currentWidget() is w.pseudo:
                w.pseudocode()
        w.status.setText(f"{ev.kind}: {where}")

    @Slot(str)
    def _failed(self, text):
        self.running = False
        self._update_actions()
        self.w.console.log(f"debugger: {text}")
        if self.dbg is None or self.dbg.exited:
            self._clear()

    def _fill(self, ip):
        d = self.dbg
        regs = d.registers()
        width = 2 * d.pointer_size
        rows = []
        for name, v in regs.items():
            what = self.describe(v) if name != "eflags" else _flags(v)
            rows.append((v if name != "eflags" and v < 1 << 63 else 0, [name.upper(), f"{v:0{width}X}", what]))
        self.registers.set_rows(rows)
        self.stack.set_rows([(v if v < 1 << 63 else 0, [f"{a:0{width}X}", f"{v:0{width}X}", self.describe(v)])
                             for a, v in d.stack(48)])
        self.modules.set_rows([(m.base, [f"{m.base:0{width}X}", f"{m.size:X}", m.path or m.name])
                               for m in sorted(d.modules.values(), key=lambda m: m.base)])
        rows = []
        for tid in sorted(d.threads):
            try:
                t_ip = d.ip(tid)
            except Exception:
                continue
            rows.append((t_ip, [f"{tid}{' *' if tid == d.current_thread() else ''}", f"{t_ip:0{width}X}",
                                self.describe(t_ip)]))
        self.threads.set_rows(rows)

    def _clear(self):
        for t in (self.registers, self.stack, self.modules, self.threads):
            t.set_rows([])

    def _follow(self, value):
        a = self.to_file(value) if self.active else None
        if a is not None:
            self.w.jump(a)

    def _edit_register(self, index):
        if not self.active or self.running:
            return
        name = self.registers.proxy.index(index.row(), 0).data()
        value = self.registers.proxy.index(index.row(), 1).data()
        text, ok = QInputDialog.getText(self.w, "Register", f"{name}:", text=value)
        if not ok:
            return
        try:
            self.dbg.set_register(name.lower(), int(text, 16))
        except Exception as e:
            self.w.console.log(f"register: {e}")
            return
        self._fill(self.dbg.ip())
        self.w.set_debug_marks(self._ip_file())

    def _update_actions(self):
        self.w.update_debug_actions()

    def shutdown(self):
        if self.active:
            try:
                if self.running:
                    self.dbg.kill()
                else:
                    self._command.emit("kill", None)
            except Exception:
                pass
        self.thread.quit()
        self.thread.wait(3000)


def _flags(v: int) -> str:
    names = [(0, "CF"), (2, "PF"), (4, "AF"), (6, "ZF"), (7, "SF"), (8, "TF"), (9, "IF"), (10, "DF"), (11, "OF")]
    return " ".join(n for bit, n in names if v >> bit & 1)
