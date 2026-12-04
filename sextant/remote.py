"""Remote debugging through the GDB Remote Serial Protocol: gdbserver (Linux, WSL, another machine), QEMU's
gdbstub (any processor it emulates), and every other stub that speaks it. The interface is the Windows debugger's.

    d = RemoteDebugger.connect("localhost", 1234, language="x86:LE:64:default")
    d = RemoteDebugger.launch_wsl("prog.elf", ["arg"])        # gdbserver inside WSL
    d = RemoteDebugger.launch_qemu("qemu-aarch64", "prog.elf") # QEMU user mode
    d.add_breakpoint(0x401000); ev = d.cont(); d.registers(); d.step_over(); d.kill()
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

from .dbgtypes import Breakpoint, DebuggerError, Event, Module

# the registers that hold the instruction pointer and the stack pointer, by GDB architecture name
IP_NAMES = ("rip", "eip", "pc", "ip", "nip")
SP_NAMES = ("rsp", "esp", "sp", "r1", "x2", "a7", "r29")
BREAK_KIND = {"x86": 1, "i386": 1, "aarch64": 4, "arm": 4, "riscv": 4, "mips": 4, "powerpc": 4, "sparc": 4}
FALLBACK_X86_64 = (["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
                    "r14", "r15", "rip"], 64, ["eflags", "cs", "ss", "ds", "es", "fs", "gs"], 32)


class Register:
    __slots__ = ("name", "bits", "number", "offset")

    def __init__(self, name, bits, number, offset):
        self.name, self.bits, self.number, self.offset = name, bits, number, offset


class RemoteDebugger:
    def __init__(self, sock: socket.socket, language: str | None = None):
        self.sock = sock
        self.sock.settimeout(None)
        self.buffer = b""
        self.ack = True
        self.lock = threading.Lock()
        self.language = language
        self.arch = ""
        self.big_endian = bool(language and ":BE:" in language)
        self.registers_: list[Register] = []
        self.breakpoints: dict[int, Breakpoint] = {}
        self.modules: dict[int, Module] = {}
        self.threads: dict[int, int] = {}
        self.base = 0                       # where the main program was loaded
        self.exited = False
        self.exit_code = None
        self.running = False
        self.attached = True
        self.last = None
        self.thread = 0
        self.pid = 0
        self.path = ""
        self.process = None                 # the gdbserver / QEMU we started
        self.on_event = None
        self.features: set = set()
        self.wow64 = False

    # ------------------------------------------------------------------------------------- starting ---
    @classmethod
    def connect(cls, host: str, port: int, language: str | None = None, timeout: float = 10.0,
                process=None, path: str = "", entry: int | None = None) -> "RemoteDebugger":
        """attach to a stub listening at host:port (entry: the program's entry point in the file, to find where
        it was loaded)"""
        deadline = time.time() + timeout
        last = None
        while True:
            try:
                sock = socket.create_connection((host, port), timeout=2)
                break
            except OSError as e:
                last = e
                if process is not None and process.poll() is not None:
                    raise DebuggerError(0, f"the debugging server stopped: {_output(process)}")
                if time.time() > deadline:
                    raise DebuggerError(0, f"cannot connect to {host}:{port}: {last}")
                time.sleep(0.2)
        d = cls(sock, language)
        d.process = process
        d.path = path
        d._handshake()
        d._find_base(entry)
        d.last = d._stop_reply(d._command("?"))
        if d.last.kind == "signal" and d.last.code in (5, 0):
            d.last.kind = "system"
        if process is not None and entry is not None and d.last.kind == "system" and d.ip() != entry + d.base:
            # stopped in the dynamic loader: on to the program's entry point
            d.last = d.run_to(entry + d.base)
        if process is not None and d.last.kind in ("system", "breakpoint", "step") and \
                (entry is None or d.ip() == entry + d.base):
            d.last.kind = "entry"
        return d

    @classmethod
    def launch_wsl(cls, path: str, args: list[str] | None = None, port: int = 0, language: str | None = None,
                   entry: int | None = None, distribution: str | None = None) -> "RemoteDebugger":
        """start a Linux program under gdbserver inside WSL and connect to it"""
        server = wsl_gdbserver(distribution)
        if server is None:
            raise DebuggerError(0, "no gdbserver in WSL (sudo apt install gdbserver)")
        port = port or _free_port()
        linux_path = _wsl_path(path, distribution)
        cmd = ["wsl"] + (["-d", distribution] if distribution else []) + \
              ["-e", server, "--once", f"localhost:{port}", linux_path] + list(args or [])
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return cls.connect("localhost", port, language, timeout=30, process=proc, path=path, entry=entry)

    @classmethod
    def launch_qemu(cls, qemu: str, path: str, args: list[str] | None = None, port: int = 0,
                    language: str | None = None, entry: int | None = None) -> "RemoteDebugger":
        """start a program under a QEMU user-mode emulator (qemu-x86_64, qemu-aarch64...) and connect to its
        gdbstub"""
        port = port or _free_port()
        cmd = [qemu, "-g", str(port), path] + list(args or [])
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return cls.connect("localhost", port, language, timeout=20, process=proc, path=path, entry=entry)

    # ------------------------------------------------------------------------------------- packets ---
    def _send(self, data: bytes):
        checksum = sum(data) & 0xFF
        self.sock.sendall(b"$" + data + b"#" + f"{checksum:02x}".encode())

    def _read_packet(self) -> bytes:
        while True:
            while b"$" not in self.buffer:
                self._fill()
            start = self.buffer.index(b"$")
            while True:
                end = self.buffer.find(b"#", start)
                if end >= 0 and len(self.buffer) >= end + 3:
                    break
                self._fill()
            body = self.buffer[start + 1:end]
            self.buffer = self.buffer[end + 3:]
            if self.ack:
                self.sock.sendall(b"+")
            return _decode_rle(body)

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            self.exited = True
            raise DebuggerError(0, "the debugging server closed the connection")
        self.buffer += chunk

    def _command(self, text: str | bytes, wait: bool = True) -> str:
        data = text.encode("latin-1") if isinstance(text, str) else text
        with self.lock:
            self._send(data)
            if self.ack:
                while True:
                    while not self.buffer:
                        self._fill()
                    c = self.buffer[:1]
                    self.buffer = self.buffer[1:]
                    if c == b"+":
                        break
                    if c == b"-":
                        self._send(data)
            if not wait:
                return ""
            while True:
                reply = self._read_packet().decode("latin-1")
                if reply.startswith("O") and not reply.startswith("OK") and _is_hex(reply[1:]):
                    self._log(bytes.fromhex(reply[1:]).decode("utf-8", "replace").rstrip("\n"))
                    continue
                return reply

    def _log(self, text):
        if self.on_event:
            self.on_event(text)

    # ----------------------------------------------------------------------------------- handshake ---
    def _handshake(self):
        reply = self._command("qSupported:multiprocess+;swbreak+;hwbreak+;xmlRegisters=i386;vContSupported+")
        self.features = set(f.split("=")[0].rstrip("+") for f in reply.split(";") if f.endswith("+") or "=" in f)
        if "QStartNoAckMode" in self.features and self._command("QStartNoAckMode") == "OK":
            self.ack = False
        self._command("Hg0")
        self._load_registers()

    def _xfer(self, obj: str, annex: str = "") -> str | None:
        out = ""
        offset = 0
        while True:
            reply = self._command(f"qXfer:{obj}:read:{annex}:{offset:x},fff")
            if not reply or reply.startswith("E") or reply[0] not in "ml":
                return None if not out else out
            out += reply[1:]
            offset += len(reply) - 1
            if reply[0] == "l":
                return out

    def _load_registers(self):
        regs = []
        xml = self._xfer("features", "target.xml") if "qXfer:features:read" in self.features else None
        if xml:
            self._parse_target(xml, regs, set())
        if not regs:
            names, bits, extra, ebits = FALLBACK_X86_64
            regs = [(n, bits) for n in names] + [(n, ebits) for n in extra]
            self.arch = self.arch or "i386:x86-64"
        number = 0
        offset = 0
        self.registers_ = []
        for name, bits, *num in regs:
            if num and num[0] is not None:
                number = num[0]
            self.registers_.append(Register(name, bits, number, offset))
            offset += bits // 8
            number += 1
        if not self.language:
            self.language = _language_of(self.arch, self.pointer_size)

    def _parse_target(self, text: str, regs: list, seen: set):
        # stubs often write xi:include without declaring the namespace, and a DOCTYPE
        text = re.sub(r"<!DOCTYPE[^>]*>", "", text)
        text = re.sub(r"<(/?)\w+:", r"<\1", text)
        text = re.sub(r"\sxmlns(:\w+)?=\"[^\"]*\"", "", text)
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return
        arch = root.find("architecture")
        if arch is not None and arch.text:
            self.arch = arch.text.strip()
        for el in root.iter():
            tag = el.tag.split("}")[-1]
            if tag == "include":
                href = el.get("href")
                if href and href not in seen:
                    seen.add(href)
                    sub = self._xfer("features", href)
                    if sub:
                        self._parse_target(sub, regs, seen)
            elif tag == "reg":
                num = el.get("regnum")
                regs.append((el.get("name"), int(el.get("bitsize")), int(num) if num else None))

    def _find_base(self, entry: int | None):
        """where the program was loaded (position-independent executables): the entry point the kernel gave,
        less the file's"""
        self.base = 0
        if entry is None:
            return
        auxv = self._xfer("auxv") if "qXfer:auxv:read" in self.features else None
        if auxv:
            data = auxv.encode("latin-1")
            size = self.pointer_size
            order = "big" if self.big_endian else "little"
            for i in range(0, len(data) - 2 * size + 1, 2 * size):
                key = int.from_bytes(data[i:i + size], order)
                value = int.from_bytes(data[i + size:i + 2 * size], order)
                if key == 9:              # AT_ENTRY
                    self.base = value - entry
                    break
        if self.path:
            self.modules[self.base] = Module(self.base, self.path)

    # ------------------------------------------------------------------------------------- stops ---
    def _stop_reply(self, reply: str) -> Event:
        if not reply:
            raise DebuggerError(0, "no answer from the debugging server")
        kind = reply[0]
        if kind in "WX":
            code = int(reply[1:].split(";")[0], 16)
            self.exited = True
            self.exit_code = code
            self._log(f"the process {'exited with code' if kind == 'W' else 'was killed by signal'} {code:#x}")
            self._close()
            return Event("exited", code=code)
        if kind not in "ST":
            raise DebuggerError(0, f"unexpected answer {reply[:60]}")
        sig = int(reply[1:3], 16)
        info = {}
        for part in reply[3:].split(";"):
            if ":" in part:
                k, v = part.split(":", 1)
                info[k] = v
        if "thread" in info:
            t = info["thread"].split(".")[-1]
            try:
                self.thread = int(t, 16)
                self._command(f"Hg{info['thread']}")
            except ValueError:
                pass
        self._threads()
        ip = self.ip()
        if sig == 5:
            if "watch" in info or "awatch" in info or "rwatch" in info:
                where = int((info.get("watch") or info.get("awatch") or info.get("rwatch")), 16)
                bp = self.breakpoints.get(where)
                if bp:
                    bp.hits += 1
                return Event("breakpoint", ip, self.thread, text=f" (data {where:#x})")
            bp = self.breakpoints.get(ip)
            if bp is not None and self._stepping is False:
                bp.hits += 1
                if bp.temporary:
                    self.remove_breakpoint(ip)
                return Event("breakpoint", ip, self.thread)
            return Event("step" if self._stepping else "signal", ip, self.thread, code=sig)
        if sig == 2:
            return Event("pause", ip, self.thread)
        return Event("signal", ip, self.thread, code=sig)

    _stepping = False

    def _resume(self, action: str) -> Event:
        if self.exited:
            return Event("exited", code=self.exit_code or 0)
        self.running = True
        try:
            ip = self.ip()
            bp = self.breakpoints.get(ip)
            if bp is not None and bp.hardware in (None, "x"):
                # off the breakpoint the thread stands on: without it for one step (GDB's way; gdbserver does
                # not step over its breakpoints)
                z, kind = bp.original
                self._command(f"z{z},{ip:x},{kind}")
                reply = self._command("s")
                self._command(f"Z{z},{ip:x},{kind}")
                if action == "s" or not reply.startswith("T05") and not reply.startswith("S05"):
                    ev = self._stop_reply(reply)
                    self.last = ev
                    return ev
            reply = self._command(action)
            ev = self._stop_reply(reply)
        finally:
            self.running = False
            self._stepping = False
        self.last = ev
        return ev

    def cont(self) -> Event:
        return self._resume("vCont;c" if "vContSupported" in self.features else "c")

    def step_into(self, thread: int | None = None) -> Event:
        self._stepping = True
        return self._resume("s")

    def step_over(self, thread: int | None = None, decode=None) -> Event:
        ip = self.ip()
        size, is_call = (decode or self._decode)(ip)
        if not is_call:
            return self.step_into()
        after = ip + size
        temp = after not in self.breakpoints
        if temp:
            self.add_breakpoint(after, temporary=True)
        ev = self.cont()
        if temp and after in self.breakpoints:
            self.remove_breakpoint(after)
        if ev.kind == "breakpoint" and ev.address == after and temp:
            ev = Event("step", after, ev.thread)
        self.last = ev
        return ev

    def run_to(self, address: int) -> Event:
        temp = address not in self.breakpoints
        if temp:
            self.add_breakpoint(address, temporary=True)
        ev = self.cont()
        if temp and address in self.breakpoints:
            self.remove_breakpoint(address)
        return ev

    def pause(self):
        """interrupt a running process (from another thread)"""
        self.sock.sendall(b"\x03")

    def kill(self):
        if self.exited:
            return
        try:
            if self.running:
                self.pause()
                return
            self._command("vKill;%x" % self.pid if self.pid else "k", wait=False)
        except Exception:
            pass
        self.exited = True
        self._close()

    def detach(self):
        for a in list(self.breakpoints):
            self.remove_breakpoint(a)
        try:
            self._command("D")
        finally:
            self.exited = True
            self._close()

    def _close(self):
        try:
            self.sock.close()
        except Exception:
            pass
        if self.process is not None:
            try:
                self.process.wait(3)
            except Exception:
                self.process.kill()

    # --------------------------------------------------------------------------------- breakpoints ---
    def add_breakpoint(self, address: int, temporary: bool = False, hardware: str | None = None,
                       size: int = 1) -> Breakpoint:
        bp = self.breakpoints.get(address)
        if bp is not None:
            return bp
        kind = BREAK_KIND.get(self.arch.split(":")[0].split("-")[0], 1)
        if self.arch.startswith("arm") and self.language and "TMode" in (self.language or ""):
            kind = 2
        z = {None: 0, "x": 1, "w": 2, "r": 3, "rw": 4}[hardware]
        reply = self._command(f"Z{z},{address:x},{size if hardware in ('w', 'r', 'rw') else kind}")
        if reply != "OK":
            raise DebuggerError(0, f"the server refused the breakpoint at {address:#x} ({reply or 'unsupported'})")
        bp = Breakpoint(address, temporary=temporary, hardware=hardware, size=size)
        bp.original = bytes([z, kind])
        self.breakpoints[address] = bp
        return bp

    def remove_breakpoint(self, address: int):
        bp = self.breakpoints.pop(address, None)
        if bp is None or self.exited:
            return
        z, kind = bp.original
        self._command(f"z{z},{address:x},{bp.size if bp.hardware in ('w', 'r', 'rw') else kind}")

    # ------------------------------------------------------------------------------------- memory ---
    def read(self, address: int, size: int) -> bytes:
        out = b""
        while size > 0:
            n = min(size, 0x800)
            reply = self._command(f"m{address:x},{n:x}")
            if not reply or reply.startswith("E") or not _is_hex(reply):
                break
            chunk = bytes.fromhex(reply)
            out += chunk
            if len(chunk) < n:
                break
            address += n
            size -= n
        return out

    def write(self, address: int, data: bytes):
        for i in range(0, len(data), 0x400):
            piece = data[i:i + 0x400]
            reply = self._command(f"M{address + i:x},{len(piece):x}:{piece.hex()}")
            if reply != "OK":
                raise DebuggerError(0, f"cannot write at {address + i:#x} ({reply})")

    def read_pointer(self, address: int) -> int:
        data = self.read(address, self.pointer_size)
        return int.from_bytes(data, "big" if self.big_endian else "little") if len(data) == self.pointer_size else 0

    def memory_map(self):
        xml = self._xfer("memory-map") if "qXfer:memory-map:read" in self.features else None
        out = []
        if xml:
            try:
                for el in ET.fromstring(xml):
                    out.append((int(el.get("start"), 0), int(el.get("length"), 0), el.get("type", ""), ""))
            except ET.ParseError:
                pass
        return out

    # ---------------------------------------------------------------------------------- registers ---
    @property
    def pointer_size(self) -> int:
        ip = self._ip_register()
        return ip.bits // 8 if ip else 8

    def _ip_register(self):
        for n in IP_NAMES:
            for r in self.registers_:
                if r.name == n:
                    return r
        return None

    def _sp_register(self):
        for n in SP_NAMES:
            for r in self.registers_:
                if r.name == n:
                    return r
        return None

    def _all(self) -> bytes:
        reply = self._command("g")
        if not reply or reply.startswith("E"):
            raise DebuggerError(0, f"cannot read the registers ({reply})")
        return bytes.fromhex(reply.replace("x", "0"))

    def registers(self, thread: int | None = None) -> dict[str, int]:
        data = self._all()
        order = "big" if self.big_endian else "little"
        out = {}
        for r in self.registers_:
            if r.bits > 64 or r.offset + r.bits // 8 > len(data):
                continue
            out[r.name] = int.from_bytes(data[r.offset:r.offset + r.bits // 8], order)
        return out

    def set_register(self, name: str, value: int, thread: int | None = None):
        r = next((r for r in self.registers_ if r.name == name), None)
        if r is None:
            raise DebuggerError(0, f"no register {name}")
        raw = value.to_bytes(r.bits // 8, "big" if self.big_endian else "little")
        reply = self._command(f"P{r.number:x}={raw.hex()}")
        if reply != "OK":                  # stubs without P: the whole set
            data = bytearray(self._all())
            data[r.offset:r.offset + len(raw)] = raw
            reply = self._command("G" + data.hex())
            if reply != "OK":
                raise DebuggerError(0, f"cannot write {name} ({reply})")

    def _register(self, r) -> int:
        if r is None:
            return 0
        reply = self._command(f"p{r.number:x}")
        if reply and not reply.startswith("E") and _is_hex(reply.replace("x", "0")):
            return int.from_bytes(bytes.fromhex(reply.replace("x", "0")), "big" if self.big_endian else "little")
        return self.registers().get(r.name, 0)

    def ip(self, thread: int | None = None) -> int:
        return self._register(self._ip_register())

    def sp(self, thread: int | None = None) -> int:
        return self._register(self._sp_register())

    def current_thread(self) -> int:
        return self.thread

    def _threads(self):
        self.threads = {}
        reply = self._command("qfThreadInfo")
        while reply and reply.startswith("m"):
            for t in reply[1:].split(","):
                t = t.split(".")[-1]
                try:
                    self.threads[int(t, 16)] = 0
                except ValueError:
                    pass
            reply = self._command("qsThreadInfo")
        if not self.threads and self.thread:
            self.threads[self.thread] = 0

    def stack(self, count: int = 32, thread: int | None = None):
        sp = self.sp()
        size = self.pointer_size
        data = self.read(sp, count * size)
        order = "big" if self.big_endian else "little"
        return [(sp + i, int.from_bytes(data[i:i + size], order)) for i in range(0, len(data) - size + 1, size)]

    def module_at(self, address: int):
        for m in self.modules.values():
            if m.base <= address < m.base + max(m.size, 1 << 32):
                return m
        return None

    def describe(self, address: int) -> str:
        return f"{address:#x}"

    # ----------------------------------------------------------------------------------- decoding ---
    def _decode(self, address: int) -> tuple[int, bool]:
        import pypcode
        if getattr(self, "_ctx_lang", None) != self.language:
            self._ctx = pypcode.Context(self.language)
            self._ctx_lang = self.language
        code = self.read(address, 16)
        try:
            tx = self._ctx.translate(code, address, 0, 0, 1)
        except Exception:
            return 4 if not (self.language or "").startswith("x86") else 1, False
        size = tx.ops[0].inputs[0].size if tx.ops else 1
        is_call = any(op.opcode in (pypcode.OpCode.CALL, pypcode.OpCode.CALLIND) for op in tx.ops)
        return size, is_call


# --------------------------------------------------------------------------------------------- helpers ---
def _decode_rle(body: bytes) -> bytes:
    """undo the run-length encoding and the escapes of a packet"""
    if b"*" not in body and b"}" not in body:
        return body
    out = bytearray()
    i = 0
    while i < len(body):
        c = body[i]
        if c == 0x7D and i + 1 < len(body):
            out.append(body[i + 1] ^ 0x20)
            i += 2
        elif c == 0x2A and out and i + 1 < len(body):
            out += bytes([out[-1]]) * (body[i + 1] - 29)
            i += 2
        else:
            out.append(c)
            i += 1
    return bytes(out)


def _is_hex(s: str) -> bool:
    return bool(s) and all(c in "0123456789abcdefABCDEF" for c in s) and len(s) % 2 == 0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _output(proc) -> str:
    try:
        out = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
    except Exception:
        out = ""
    return out.strip()[-500:]


def _language_of(arch: str, pointer_size: int) -> str:
    a = arch.lower()
    if "x86-64" in a or a == "i386:x86-64":
        return "x86:LE:64:default"
    if a.startswith("i386") or a.startswith("i8086"):
        return "x86:LE:32:default"
    if a.startswith("aarch64"):
        return "AARCH64:LE:64:v8A"
    if a.startswith("arm"):
        return "ARM:LE:32:v8"
    if a.startswith("riscv"):
        return "RISCV:LE:64:default" if pointer_size == 8 else "RISCV:LE:32:default"
    if a.startswith("mips"):
        return "MIPS:BE:64:default" if pointer_size == 8 else "MIPS:BE:32:default"
    if a.startswith("powerpc"):
        return "PowerPC:BE:64:default" if pointer_size == 8 else "PowerPC:BE:32:default"
    return "x86:LE:64:default"


def _wsl_path(path: str, distribution: str | None = None) -> str:
    path = os.path.abspath(path)
    m = re.match(r"^\\\\wsl(?:\.localhost|\$)\\[^\\]+(\\.*)$", path)
    if m:
        return m.group(1).replace("\\", "/")
    drive, rest = os.path.splitdrive(path)
    return f"/mnt/{drive[0].lower()}{rest.replace(os.sep, '/')}"


_GDBSERVER_DIR = "$HOME/.local/share/sextant/gdbserver"


def find_qemu(language: str) -> str | None:
    """a QEMU user-mode emulator for a processor: %SEXTANT_QEMU% (a folder or the program), or on the PATH"""
    name = {"x86:LE:64": "qemu-x86_64", "x86:LE:32": "qemu-i386", "AARCH64:LE:64": "qemu-aarch64",
            "ARM:LE:32": "qemu-arm", "ARM:BE:32": "qemu-armeb", "MIPS:BE:32": "qemu-mips", "MIPS:LE:32": "qemu-mipsel",
            "MIPS:BE:64": "qemu-mips64", "MIPS:LE:64": "qemu-mips64el", "PowerPC:BE:32": "qemu-ppc",
            "PowerPC:BE:64": "qemu-ppc64", "PowerPC:LE:64": "qemu-ppc64le", "RISCV:LE:64": "qemu-riscv64",
            "RISCV:LE:32": "qemu-riscv32", "sparc:BE:32": "qemu-sparc", "sparc:BE:64": "qemu-sparc64",
            "68000:BE:32": "qemu-m68k"}.get(":".join(language.split(":")[:3]))
    if name is None:
        return None
    env = os.environ.get("SEXTANT_QEMU")
    exe = name + (".exe" if sys.platform == "win32" else "")
    if env:
        if os.path.isdir(env) and os.path.exists(os.path.join(env, exe)):
            return os.path.join(env, exe)
        if os.path.isfile(env) and os.path.basename(env).startswith(name):
            return env
    return shutil.which(name)


def wsl_available() -> bool:
    return sys.platform == "win32" and shutil.which("wsl") is not None


def wsl_gdbserver(distribution: str | None = None, install: bool = True) -> str | None:
    """the gdbserver inside WSL: the system's, or one Sextant unpacked for the user (apt-get download, no
    administrator rights needed)"""
    if not wsl_available():
        return None
    base = ["wsl"] + (["-d", distribution] if distribution else []) + ["-e", "sh", "-c"]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    script = (f'command -v gdbserver || {{ f="{_GDBSERVER_DIR}/usr/bin/gdbserver"; [ -x "$f" ] && echo "$f"; }}')
    def paths(out: bytes) -> list[str]:
        # wsl.exe writes its own messages in UTF-16 (no distribution installed...): only absolute paths count
        text = out.decode("utf-8", "replace").replace(" ", "")
        return [line.strip() for line in text.splitlines() if line.strip().startswith("/")]
    try:
        found = paths(subprocess.run(base + [script], capture_output=True, timeout=60, creationflags=flags).stdout)
    except Exception:
        return None
    if found:
        return found[-1]
    if not install:
        return None
    script = (f'set -e; d="{_GDBSERVER_DIR}"; mkdir -p "$d"; cd "$d"; apt-get download gdbserver >/dev/null 2>&1; '
              f'dpkg -x gdbserver_*.deb .; rm -f gdbserver_*.deb; echo "$d/usr/bin/gdbserver"')
    try:
        out = paths(subprocess.run(base + [script], capture_output=True, timeout=300, creationflags=flags).stdout)
    except Exception:
        return None
    return out[-1] if out else None
