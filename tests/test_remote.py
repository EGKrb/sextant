"""Remote debugging (GDB Remote Serial Protocol): a stub written here checks the protocol everywhere; QEMU and
gdbserver in WSL check real programs when they are installed."""
import os
import shutil
import socket
import subprocess
import sys
import threading

import pytest

from sextant import Program
from sextant import remote
from sextant.remote import RemoteDebugger


# ------------------------------------------------------------------------------------------- a small stub ---
TARGET = ('<?xml version="1.0"?><!DOCTYPE target SYSTEM "gdb-target.dtd"><target><architecture>i386:x86-64'
          '</architecture><xi:include href="core.xml"/></target>')
CORE = ('<feature name="org.gnu.gdb.i386.core">' +
        "".join(f'<reg name="{n}" bitsize="64"/>' for n in
                ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
                 "r14", "r15", "rip"]) + '<reg name="eflags" bitsize="32"/></feature>')


class Stub(threading.Thread):
    """a pretend target: running goes to the next breakpoint after rip (or exits with 48)"""

    def __init__(self):
        super().__init__(daemon=True)
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.regs = {n: 0 for n in ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10",
                                    "r11", "r12", "r13", "r14", "r15", "rip"]}
        self.regs.update(rip=0x401000, rsp=0x7ff000, rdi=6)
        self.eflags = 0x202
        self.memory = bytearray(0x1000)            # at 0x7ff000
        self.memory[0:8] = (0x401234).to_bytes(8, "little")
        self.breakpoints = set()
        self.ack = True

    def reply(self, conn, text: str):
        data = text.encode("latin-1")
        # run-length encode a run of zeros, as stubs do
        data = data.replace(b"0000000000", b"0*&") if len(data) > 40 else data
        conn.sendall(b"$" + data + b"#" + f"{sum(data) & 0xFF:02x}".encode())

    def run(self):
        conn, _ = self.server.accept()
        buf = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
            while b"#" in buf and b"$" in buf:
                start = buf.index(b"$")
                end = buf.index(b"#", start)
                if len(buf) < end + 3:
                    break
                packet = buf[start + 1:end].decode("latin-1")
                buf = buf[end + 3:]
                if self.ack:
                    conn.sendall(b"+")
                answer = self.handle(packet)
                if answer is not None:
                    self.reply(conn, answer)

    def regs_hex(self):
        return "".join(self.regs[n].to_bytes(8, "little").hex() for n in self.regs) + \
            self.eflags.to_bytes(4, "little").hex()

    def handle(self, p: str):
        if p.startswith("qSupported"):
            return "PacketSize=4000;qXfer:features:read+;QStartNoAckMode+;vContSupported+;swbreak+"
        if p == "QStartNoAckMode":
            self.ack = False
            return "OK"
        if p.startswith("qXfer:features:read:"):
            annex, rng = p.split(":")[3], p.split(":")[4]
            off, n = (int(x, 16) for x in rng.split(","))
            doc = TARGET if annex == "target.xml" else CORE
            piece = doc[off:off + n]
            return ("l" if off + n >= len(doc) else "m") + piece
        if p.startswith("H") or p.startswith("qfThreadInfo"):
            return "OK" if p.startswith("H") else "m1"
        if p == "qsThreadInfo":
            return "l"
        if p == "?":
            return "T05thread:1;"
        if p == "g":
            return self.regs_hex()
        if p.startswith("p"):
            i = int(p[1:], 16)
            names = list(self.regs)
            return self.regs[names[i]].to_bytes(8, "little").hex() if i < len(names) else \
                self.eflags.to_bytes(4, "little").hex()
        if p.startswith("P"):
            i, v = p[1:].split("=")
            self.regs[list(self.regs)[int(i, 16)]] = int.from_bytes(bytes.fromhex(v), "little")
            return "OK"
        if p.startswith("m"):
            a, n = (int(x, 16) for x in p[1:].split(","))
            o = a - 0x7ff000
            return self.memory[o:o + n].hex() if 0 <= o < len(self.memory) else "E14"
        if p.startswith("M"):
            head, data = p[1:].split(":")
            a, n = (int(x, 16) for x in head.split(","))
            self.memory[a - 0x7ff000:a - 0x7ff000 + n] = bytes.fromhex(data)
            return "OK"
        if p.startswith("Z0") or p.startswith("z0"):
            a = int(p.split(",")[1], 16)
            (self.breakpoints.add if p[0] == "Z" else self.breakpoints.discard)(a)
            return "OK"
        if p.startswith("Z"):
            return ""                                  # no hardware breakpoints
        if p in ("c", "vCont;c"):
            later = sorted(b for b in self.breakpoints if b > self.regs["rip"])
            if not later:
                return "W30"
            self.regs["rip"] = later[0]
            return "T05thread:1;swbreak:;"
        if p == "s":
            self.regs["rip"] += 1
            return "T05thread:1;"
        if p.startswith("vKill") or p == "k":
            return "OK"
        return ""


def test_protocol():
    stub = Stub()
    stub.start()
    d = RemoteDebugger.connect("127.0.0.1", stub.port, "x86:LE:64:default")
    assert d.arch == "i386:x86-64" and len(d.registers_) == 18 and not d.ack
    assert d.ip() == 0x401000 and d.sp() == 0x7ff000
    regs = d.registers()
    assert regs["rdi"] == 6 and regs["eflags"] == 0x202
    assert d.read_pointer(0x7ff000) == 0x401234
    d.write(0x7ff010, b"sextant")
    assert d.read(0x7ff010, 7) == b"sextant"
    assert d.read(0x7ff000, 0x100)[0x10:0x17] == b"sextant"          # through the RLE of the zeros
    d.set_register("rax", 0x1122)
    assert d.registers()["rax"] == 0x1122
    d.add_breakpoint(0x401100)
    d.add_breakpoint(0x401200)
    ev = d.cont()
    assert ev.kind == "breakpoint" and ev.address == 0x401100
    ev = d.step_into()                     # off the breakpoint: removed for the step, put back
    assert ev.kind == "step" and d.ip() == 0x401101 and 0x401100 in stub.breakpoints
    ev = d.cont()
    assert ev.address == 0x401200 and d.breakpoints[0x401200].hits == 1
    with pytest.raises(remote.DebuggerError):
        d.add_breakpoint(0x7ff000, hardware="w", size=4)
    ev = d.cont()
    assert ev.kind == "exited" and ev.code == 0x30


def test_rle():
    assert remote._decode_rle(b"0* ") == b"0000"
    assert remote._decode_rle(b"a}\x03b") == b"a#b"


# ------------------------------------------------------------------------------------------ real targets ---
QEMU_DIRS = [os.environ.get("SEXTANT_QEMU", ""), os.path.expanduser(r"~\qemu-windows\install")]


def qemu(name):
    for d in QEMU_DIRS:
        p = os.path.join(d, name + (".exe" if sys.platform == "win32" else ""))
        if d and os.path.exists(p):
            try:
                if "-g port" in subprocess.run([p, "-h"], capture_output=True, text=True, timeout=20).stdout:
                    return p
            except Exception:
                pass
    return shutil.which(name)


def run_program(d, p, arch):
    compute = p.address_of("compute") + d.base
    counter = p.address_of("counter") + d.base
    assert d.last.kind == "entry" and d.ip() == p.binary.entries[0][0] + d.base
    d.add_breakpoint(compute)
    ev = d.cont()
    assert ev.kind == "breakpoint" and ev.address == compute
    r = d.registers()
    assert ((r["rdi"], r["rsi"]) if arch == "x86_64" else (r["x0"], r["x1"])) == (6, 7)
    assert d.step_into().kind == "step" and d.step_over().kind == "step"
    ev = d.cont()
    assert ev.address == compute and d.breakpoints[compute].hits == 2
    d.remove_breakpoint(compute)
    d.write(counter, (100).to_bytes(4, "little"))
    assert int.from_bytes(d.read(counter, 4), "little") == 100
    ev = d.cont()
    assert ev.kind == "exited" and ev.code == 48


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_qemu(sample, arch):
    q = qemu(f"qemu-{arch}")
    if not q:
        pytest.skip("no QEMU user-mode emulator with a gdbstub")
    p = Program.open(sample(f"dbgtest-linux-{arch}.elf"))
    d = RemoteDebugger.launch_qemu(q, p.binary.path, language=p.binary.language, entry=p.binary.entries[0][0])
    try:
        run_program(d, p, arch)
    finally:
        d.kill()
        p.close()


def test_wsl_gdbserver(sample):
    if not remote.wsl_available() or not remote.wsl_gdbserver(install=False):
        pytest.skip("no gdbserver in WSL")
    p = Program.open(sample("dbgtest-linux-x86_64.elf"))
    d = RemoteDebugger.launch_wsl(p.binary.path, language=p.binary.language, entry=p.binary.entries[0][0])
    try:
        counter = p.address_of("counter") + d.base
        d.add_breakpoint(counter, hardware="w", size=4)        # gdbserver has watchpoints
        ev = d.cont()
        assert ev.kind == "breakpoint" and int.from_bytes(d.read(counter, 4), "little") == 42
        d.remove_breakpoint(counter)
        assert d.cont().code == 48
    finally:
        d.kill()
        p.close()
