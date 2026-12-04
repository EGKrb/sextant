"""A user-mode debugger for Windows programs (x64, and 32-bit programs under WOW64), on the Win32 debugging API.

    dbg = Debugger.launch(r"C:\\path\\prog.exe", ["arg"])     # stops at the entry point
    dbg.add_breakpoint(dbg.base + 0x1234)
    ev = dbg.cont()                       # runs to the next stop: Event(kind="breakpoint", address=...)
    regs = dbg.registers()                # {"rip": ..., "rax": ...}
    dbg.step_over(); dbg.step_into()
    data = dbg.read(regs["rsp"], 64)
    dbg.kill()

The waiting and resuming calls (launch/attach, cont, step_*) must come from one thread: the one that started the
debugging (a Windows rule). Reading and writing memory or registers can come from any thread while the process is
stopped.
"""
from __future__ import annotations

import ctypes
import os
import struct
import subprocess
import sys
from ctypes import wintypes as W
from dataclasses import dataclass, field

if sys.platform != "win32":                       # pragma: no cover
    raise ImportError("the debugger runs on Windows")

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

# --------------------------------------------------------------------------------------------- constants ---
DEBUG_ONLY_THIS_PROCESS = 0x2
CREATE_NEW_CONSOLE = 0x10
CREATE_UNICODE_ENVIRONMENT = 0x400
INFINITE = 0xFFFFFFFF
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001

EXCEPTION_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, CREATE_PROCESS_DEBUG_EVENT = 1, 2, 3
EXIT_THREAD_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT = 4, 5, 6
UNLOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT, RIP_EVENT = 7, 8, 9

EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004
STATUS_WX86_BREAKPOINT = 0x4000001F
STATUS_WX86_SINGLE_STEP = 0x4000001E
EXCEPTION_NAMES = {
    0xC0000005: "access violation", 0xC000001D: "illegal instruction", 0xC0000094: "integer division by zero",
    0xC0000095: "integer overflow", 0xC00000FD: "stack overflow", 0xC0000096: "privileged instruction",
    0x80000002: "datatype misalignment", 0xC0000409: "stack buffer overrun", 0xE06D7363: "C++ exception",
    0xC0000374: "heap corruption", 0x40010006: "debug print", 0x406D1388: "thread name",
}

CONTEXT_AMD64 = 0x00100000
CONTEXT_I386 = 0x00010000
CONTEXT_CONTROL, CONTEXT_INTEGER, CONTEXT_SEGMENTS, CONTEXT_FLOATING, CONTEXT_DEBUG = 1, 2, 4, 8, 0x10
TRAP_FLAG = 0x100

PROCESS_ALL_ACCESS = 0x1FFFFF
MEM_COMMIT = 0x1000
PAGE_NAMES = {0x01: "---", 0x02: "R--", 0x04: "RW-", 0x08: "RW-c", 0x10: "--X", 0x20: "R-X", 0x40: "RWX",
              0x80: "RWXc"}


# ---------------------------------------------------------------------------------------------- structures ---
class EXCEPTION_RECORD(ctypes.Structure):
    _fields_ = [("ExceptionCode", W.DWORD), ("ExceptionFlags", W.DWORD), ("ExceptionRecord", ctypes.c_void_p),
                ("ExceptionAddress", ctypes.c_void_p), ("NumberParameters", W.DWORD),
                ("ExceptionInformation", ctypes.c_size_t * 15)]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("ExceptionRecord", EXCEPTION_RECORD), ("dwFirstChance", W.DWORD)]


class CREATE_THREAD_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("hThread", W.HANDLE), ("lpThreadLocalBase", ctypes.c_void_p), ("lpStartAddress", ctypes.c_void_p)]


class CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("hFile", W.HANDLE), ("hProcess", W.HANDLE), ("hThread", W.HANDLE),
                ("lpBaseOfImage", ctypes.c_void_p), ("dwDebugInfoFileOffset", W.DWORD), ("nDebugInfoSize", W.DWORD),
                ("lpThreadLocalBase", ctypes.c_void_p), ("lpStartAddress", ctypes.c_void_p),
                ("lpImageName", ctypes.c_void_p), ("fUnicode", W.WORD)]


class EXIT_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("dwExitCode", W.DWORD)]


class LOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("hFile", W.HANDLE), ("lpBaseOfDll", ctypes.c_void_p), ("dwDebugInfoFileOffset", W.DWORD),
                ("nDebugInfoSize", W.DWORD), ("lpImageName", ctypes.c_void_p), ("fUnicode", W.WORD)]


class UNLOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p)]


class OUTPUT_DEBUG_STRING_INFO(ctypes.Structure):
    _fields_ = [("lpDebugStringData", ctypes.c_void_p), ("fUnicode", W.WORD), ("nDebugStringLength", W.WORD)]


class _U(ctypes.Union):
    _fields_ = [("Exception", EXCEPTION_DEBUG_INFO), ("CreateThread", CREATE_THREAD_DEBUG_INFO),
                ("CreateProcessInfo", CREATE_PROCESS_DEBUG_INFO), ("ExitThread", EXIT_DEBUG_INFO),
                ("ExitProcess", EXIT_DEBUG_INFO), ("LoadDll", LOAD_DLL_DEBUG_INFO),
                ("UnloadDll", UNLOAD_DLL_DEBUG_INFO), ("DebugString", OUTPUT_DEBUG_STRING_INFO)]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [("dwDebugEventCode", W.DWORD), ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD), ("u", _U)]


class M128A(ctypes.Structure):
    _fields_ = [("Low", ctypes.c_uint64), ("High", ctypes.c_int64)]


class CONTEXT64(ctypes.Structure):
    _fields_ = ([(f"P{i}Home", ctypes.c_uint64) for i in range(1, 7)] +
                [("ContextFlags", W.DWORD), ("MxCsr", W.DWORD)] +
                [(n, W.WORD) for n in ("SegCs", "SegDs", "SegEs", "SegFs", "SegGs", "SegSs")] +
                [("EFlags", W.DWORD)] +
                [(n, ctypes.c_uint64) for n in ("Dr0", "Dr1", "Dr2", "Dr3", "Dr6", "Dr7")] +
                [(n, ctypes.c_uint64) for n in ("Rax", "Rcx", "Rdx", "Rbx", "Rsp", "Rbp", "Rsi", "Rdi", "R8", "R9",
                                                "R10", "R11", "R12", "R13", "R14", "R15", "Rip")] +
                [("FltSave", ctypes.c_byte * 512), ("VectorRegister", M128A * 26), ("VectorControl", ctypes.c_uint64),
                 ("DebugControl", ctypes.c_uint64), ("LastBranchToRip", ctypes.c_uint64),
                 ("LastBranchFromRip", ctypes.c_uint64), ("LastExceptionToRip", ctypes.c_uint64),
                 ("LastExceptionFromRip", ctypes.c_uint64)])


class CONTEXT32(ctypes.Structure):
    _fields_ = ([("ContextFlags", W.DWORD)] +
                [(n, W.DWORD) for n in ("Dr0", "Dr1", "Dr2", "Dr3", "Dr6", "Dr7")] +
                [("FloatSave", ctypes.c_byte * 112)] +
                [(n, W.DWORD) for n in ("SegGs", "SegFs", "SegEs", "SegDs", "Edi", "Esi", "Ebx", "Edx", "Ecx", "Eax",
                                        "Ebp", "Eip", "SegCs", "EFlags", "Esp", "SegSs")] +
                [("ExtendedRegisters", ctypes.c_byte * 512)])


assert ctypes.sizeof(CONTEXT64) == 1232 and ctypes.sizeof(CONTEXT32) == 716


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", W.DWORD), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR), ("lpTitle", W.LPWSTR),
                ("dwX", W.DWORD), ("dwY", W.DWORD), ("dwXSize", W.DWORD), ("dwYSize", W.DWORD),
                ("dwXCountChars", W.DWORD), ("dwYCountChars", W.DWORD), ("dwFillAttribute", W.DWORD),
                ("dwFlags", W.DWORD), ("wShowWindow", W.WORD), ("cbReserved2", W.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", W.HANDLE), ("hStdOutput", W.HANDLE),
                ("hStdError", W.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", W.HANDLE), ("hThread", W.HANDLE), ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD)]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", W.DWORD), ("PartitionId", W.WORD), ("RegionSize", ctypes.c_size_t),
                ("State", W.DWORD), ("Protect", W.DWORD), ("Type", W.DWORD)]


def _fn(name, res, *args):
    f = getattr(k32, name)
    f.restype = res
    f.argtypes = list(args)
    return f


CreateProcessW = _fn("CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, W.BOOL,
                     W.DWORD, ctypes.c_void_p, W.LPCWSTR, ctypes.POINTER(STARTUPINFOW),
                     ctypes.POINTER(PROCESS_INFORMATION))
DebugActiveProcess = _fn("DebugActiveProcess", W.BOOL, W.DWORD)
DebugActiveProcessStop = _fn("DebugActiveProcessStop", W.BOOL, W.DWORD)
DebugSetProcessKillOnExit = _fn("DebugSetProcessKillOnExit", W.BOOL, W.BOOL)
WaitForDebugEventEx = _fn("WaitForDebugEventEx", W.BOOL, ctypes.POINTER(DEBUG_EVENT), W.DWORD)
ContinueDebugEvent = _fn("ContinueDebugEvent", W.BOOL, W.DWORD, W.DWORD, W.DWORD)
ReadProcessMemory = _fn("ReadProcessMemory", W.BOOL, W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                        ctypes.POINTER(ctypes.c_size_t))
WriteProcessMemory = _fn("WriteProcessMemory", W.BOOL, W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                         ctypes.POINTER(ctypes.c_size_t))
FlushInstructionCache = _fn("FlushInstructionCache", W.BOOL, W.HANDLE, ctypes.c_void_p, ctypes.c_size_t)
GetThreadContext = _fn("GetThreadContext", W.BOOL, W.HANDLE, ctypes.c_void_p)
SetThreadContext = _fn("SetThreadContext", W.BOOL, W.HANDLE, ctypes.c_void_p)
Wow64GetThreadContext = _fn("Wow64GetThreadContext", W.BOOL, W.HANDLE, ctypes.c_void_p)
Wow64SetThreadContext = _fn("Wow64SetThreadContext", W.BOOL, W.HANDLE, ctypes.c_void_p)
IsWow64Process = _fn("IsWow64Process", W.BOOL, W.HANDLE, ctypes.POINTER(W.BOOL))
TerminateProcess = _fn("TerminateProcess", W.BOOL, W.HANDLE, W.UINT)
DebugBreakProcess = _fn("DebugBreakProcess", W.BOOL, W.HANDLE)
CloseHandle = _fn("CloseHandle", W.BOOL, W.HANDLE)
OpenProcess = _fn("OpenProcess", W.HANDLE, W.DWORD, W.BOOL, W.DWORD)
VirtualQueryEx = _fn("VirtualQueryEx", ctypes.c_size_t, W.HANDLE, ctypes.c_void_p,
                     ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t)
GetFinalPathNameByHandleW = _fn("GetFinalPathNameByHandleW", W.DWORD, W.HANDLE, W.LPWSTR, W.DWORD, W.DWORD)


class DebuggerError(OSError):
    pass


def _check(ok, what):
    if not ok:
        err = ctypes.get_last_error()
        raise DebuggerError(err, f"{what}: {ctypes.FormatError(err).strip()}")


# --------------------------------------------------------------------------------------------------- model ---
@dataclass
class Module:
    base: int
    path: str
    size: int = 0

    @property
    def name(self):
        return os.path.basename(self.path) if self.path else f"module_{self.base:x}"


@dataclass
class Event:
    """why the process stopped"""
    kind: str                 # entry, breakpoint, step, exception, pause, system, exited, ...
    address: int = 0
    thread: int = 0
    code: int = 0             # exception code / exit code
    first_chance: bool = True
    text: str = ""

    def __str__(self):
        if self.kind == "exited":
            return f"the process exited with code {self.code:#x}"
        if self.kind == "exception":
            name = EXCEPTION_NAMES.get(self.code, f"exception {self.code:#010x}")
            return f"{name} at {self.address:#x} ({'first' if self.first_chance else 'second'} chance){self.text}"
        return f"{self.kind} at {self.address:#x} (thread {self.thread})"


@dataclass
class Breakpoint:
    address: int
    original: bytes = b""
    enabled: bool = True
    temporary: bool = False
    hardware: str | None = None     # None (int3), "x" (execute), "w" (write), "rw" (read/write)
    size: int = 1
    hits: int = 0


REGS64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
          "r15", "rip", "eflags"]
REGS32 = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags"]


class Debugger:
    def __init__(self):
        self.pid = 0
        self.process = None
        self.threads: dict[int, int] = {}       # thread id -> handle
        self.main_thread = 0
        self.modules: dict[int, Module] = {}
        self.base = 0                           # where the main module is loaded
        self.path = ""
        self.wow64 = False
        self.breakpoints: dict[int, Breakpoint] = {}
        self.output: list[str] = []             # OutputDebugString text
        self.running = False
        self.exited = False
        self.exit_code = None
        self.attached = False
        self._event = DEBUG_EVENT()
        self._pending: tuple[int, int] | None = None     # (process id, thread id) of the event to continue
        self._pending_status = DBG_CONTINUE
        self._reinsert: dict[int, int] = {}     # thread -> breakpoint address to write back after a step
        self._stepping: set[int] = set()        # threads the user is stepping
        self._seen_system = 0
        self._stop_at_entry = True
        self._entry = 0
        self.on_event = None                    # callback(text) for module loads, debug strings...

    # ---------------------------------------------------------------------------------------- start ---
    @classmethod
    def launch(cls, path: str, args: list[str] | None = None, cwd: str | None = None,
               stop_at: str = "entry", new_console: bool = True) -> "Debugger":
        """start path under the debugger and run it to its entry point (stop_at="system": to the system
        breakpoint, before the process' DLLs initialize)"""
        d = cls()
        path = os.path.abspath(path)
        d.path = path
        cmdline = subprocess.list2cmdline([path] + list(args or []))
        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(si)
        pi = PROCESS_INFORMATION()
        buf = ctypes.create_unicode_buffer(cmdline)
        flags = DEBUG_ONLY_THIS_PROCESS | CREATE_UNICODE_ENVIRONMENT | (CREATE_NEW_CONSOLE if new_console else 0)
        _check(CreateProcessW(path, buf, None, None, False, flags, None, cwd or os.path.dirname(path),
                              ctypes.byref(si), ctypes.byref(pi)), f"cannot start {path}")
        CloseHandle(pi.hThread)
        CloseHandle(pi.hProcess)        # the debug events give their own handles
        d.pid = pi.dwProcessId
        d._stop_at_entry = stop_at == "entry"
        ev = d._run()
        while ev.kind not in ("entry", "system", "exited") or (ev.kind == "system" and d._stop_at_entry):
            ev = d._run()
        d.last = ev
        return d

    @classmethod
    def attach(cls, pid: int) -> "Debugger":
        d = cls()
        _check(DebugActiveProcess(pid), f"cannot attach to {pid}")
        DebugSetProcessKillOnExit(False)
        d.pid = pid
        d.attached = True
        d._stop_at_entry = False
        ev = d._run()
        while ev.kind not in ("system", "exited", "pause"):
            ev = d._run()
        d.last = ev
        return d

    # ----------------------------------------------------------------------------------------- loop ---
    def _continue(self):
        if self._pending:
            pid, tid = self._pending
            self._pending = None
            _check(ContinueDebugEvent(pid, tid, self._pending_status), "ContinueDebugEvent")
            self._pending_status = DBG_CONTINUE

    def _run(self) -> Event:
        """resume and wait for the next stop"""
        if self.exited:
            return Event("exited", code=self.exit_code or 0)
        self._continue()
        self.running = True
        try:
            while True:
                ev = self._wait()
                if ev is not None:
                    return ev
                self._continue()
        finally:
            self.running = False

    def _wait(self) -> Event | None:
        e = self._event
        _check(WaitForDebugEventEx(ctypes.byref(e), INFINITE), "WaitForDebugEvent")
        self._pending = (e.dwProcessId, e.dwThreadId)
        self._pending_status = DBG_CONTINUE
        code = e.dwDebugEventCode
        tid = e.dwThreadId
        if code == CREATE_PROCESS_DEBUG_EVENT:
            info = e.u.CreateProcessInfo
            self.process = info.hProcess
            self.threads[tid] = info.hThread
            self.main_thread = tid
            self.base = info.lpBaseOfImage or 0
            wow = W.BOOL()
            IsWow64Process(self.process, ctypes.byref(wow))
            self.wow64 = bool(wow.value)
            path = _handle_path(info.hFile) or self.path
            if info.hFile:
                CloseHandle(info.hFile)
            self.path = self.path or path
            self.modules[self.base] = Module(self.base, path, self._image_size(self.base))
            self._entry = self._entry_point(self.base)
            for bp in list(self.breakpoints.values()):
                self._arm(bp)
            if self._stop_at_entry and self._entry and self._entry not in self.breakpoints:
                self.add_breakpoint(self._entry, temporary=True)
            self._log(f"process {self.pid} ({'32' if self.wow64 else '64'}-bit) {path} at {self.base:#x}")
            return None
        if code == CREATE_THREAD_DEBUG_EVENT:
            self.threads[tid] = e.u.CreateThread.hThread
            for bp in self.breakpoints.values():          # debug registers are per thread
                if bp.hardware and bp.enabled:
                    self._set_hardware(tid, bp)
            return None
        if code == EXIT_THREAD_DEBUG_EVENT:
            self.threads.pop(tid, None)
            return None
        if code == EXIT_PROCESS_DEBUG_EVENT:
            self.exited = True
            self.exit_code = e.u.ExitProcess.dwExitCode
            self._continue()
            self._log(f"the process exited with code {self.exit_code:#x}")
            return Event("exited", code=self.exit_code, thread=tid)
        if code == LOAD_DLL_DEBUG_EVENT:
            info = e.u.LoadDll
            path = _handle_path(info.hFile)
            if info.hFile:
                CloseHandle(info.hFile)
            base = info.lpBaseOfDll or 0
            self.modules[base] = Module(base, path, self._image_size(base))
            self._log(f"loaded {path} at {base:#x}")
            return None
        if code == UNLOAD_DLL_DEBUG_EVENT:
            self.modules.pop(e.u.UnloadDll.lpBaseOfDll or 0, None)
            return None
        if code == OUTPUT_DEBUG_STRING_EVENT:
            info = e.u.DebugString
            n = info.nDebugStringLength
            raw = self.read(info.lpDebugStringData or 0, n * (2 if info.fUnicode else 1))
            text = raw.decode("utf-16-le" if info.fUnicode else "mbcs", "replace").rstrip("\0\r\n")
            self.output.append(text)
            self._log(f"debug string: {text}")
            return None
        if code == EXCEPTION_DEBUG_EVENT:
            return self._exception(tid, e.u.Exception)
        return None

    def _exception(self, tid: int, info: EXCEPTION_DEBUG_INFO) -> Event | None:
        rec = info.ExceptionRecord
        code = rec.ExceptionCode
        address = rec.ExceptionAddress or 0
        if code in (EXCEPTION_BREAKPOINT, STATUS_WX86_BREAKPOINT):
            bp = self.breakpoints.get(address)
            if bp is not None and bp.hardware is None and bp.enabled:
                bp.hits += 1
                self._write_raw(address, bp.original)
                self._set_ip(tid, address)
                if bp.temporary:
                    del self.breakpoints[address]
                    kind = "entry" if address == self._entry else "breakpoint"
                else:
                    self._reinsert[tid] = address
                    kind = "breakpoint"
                self._stepping.discard(tid)
                return Event(kind, address, tid)
            # the system breakpoints (the loader's, and WOW64's for a 32-bit program)
            self._seen_system += 1
            return Event("system" if self._seen_system <= (2 if self.wow64 else 1) else "pause", address, tid)
        if code in (EXCEPTION_SINGLE_STEP, STATUS_WX86_SINGLE_STEP):
            dr6 = self._context(tid)[1]
            hit = None
            if dr6 & 0xF:                                   # a hardware breakpoint
                for bp in self.breakpoints.values():
                    if bp.hardware and bp.enabled and dr6 & (1 << self._slot(bp)):
                        hit = bp
                self._clear_dr6(tid)
            reinsert = self._reinsert.pop(tid, None)
            if reinsert is not None and reinsert in self.breakpoints and self.breakpoints[reinsert].enabled:
                self._write_raw(reinsert, b"\xcc")
            if hit is not None:
                hit.hits += 1
                ip = self.ip(tid)
                if hit.hardware == "x":
                    self._set_resume_flag(tid)
                self._stepping.discard(tid)
                return Event("breakpoint", ip if hit.hardware != "x" else hit.address, tid,
                             text=f" ({hit.hardware} {hit.address:#x})")
            if tid in self._stepping:
                self._stepping.discard(tid)
                return Event("step", self.ip(tid), tid)
            return None                                     # the step that wrote a breakpoint back
        # another exception: the program's; it is passed to the program when it resumes
        self._pending_status = DBG_EXCEPTION_NOT_HANDLED
        info_text = ""
        if code == 0xC0000005 and rec.NumberParameters >= 2:
            op = {0: "reading", 1: "writing", 8: "executing"}.get(rec.ExceptionInformation[0], "accessing")
            info_text = f": {op} {rec.ExceptionInformation[1]:#x}"
        if code in (0x40010006, 0x4001000A, 0x406D1388):    # debug strings, thread names: not stops
            return None
        return Event("exception", address, tid, code, bool(info.dwFirstChance), info_text)

    def _log(self, text):
        if self.on_event:
            self.on_event(text)

    # ---------------------------------------------------------------------------------- execution ---
    def cont(self) -> Event:
        """run until something stops the process"""
        tid = self.current_thread()
        if tid in self._reinsert:
            # the thread stands on a breakpoint it hit: one step with the original byte, which writes the
            # breakpoint back (that step does not stop), then on
            self._set_trap(tid)
        ev = self._run()
        self.last = ev
        return ev

    def step_into(self, thread: int | None = None) -> Event:
        tid = thread or self.current_thread()
        self._stepping.add(tid)
        self._set_trap(tid)                  # (on a breakpoint it hit, the step also writes it back)
        ev = self._run()
        self.last = ev
        return ev

    def step_over(self, thread: int | None = None, decode=None) -> Event:
        """a call runs to its return; other instructions are stepped into (decode: address -> (size, is_call))"""
        tid = thread or self.current_thread()
        ip = self.ip(tid)
        size, is_call = (decode or self._decode)(ip)
        if not is_call:
            return self.step_into(tid)
        after = ip + size
        temp = after not in self.breakpoints
        if temp:
            self.add_breakpoint(after, temporary=True)
        ev = self.cont()
        if temp and after in self.breakpoints and ev.kind != "exited":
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
        """stop a running process (from another thread); the waiting call returns a "pause" event"""
        if self.process:
            _check(DebugBreakProcess(self.process), "DebugBreakProcess")

    def kill(self):
        if self.exited:
            return
        if self.process:
            TerminateProcess(self.process, 1)
        if not self.running:
            while not self.exited:
                try:
                    self._run()
                except DebuggerError:
                    break

    def detach(self):
        for bp in list(self.breakpoints.values()):
            self.remove_breakpoint(bp.address)
        self._continue()
        DebugActiveProcessStop(self.pid)
        self.exited = True

    # -------------------------------------------------------------------------------- breakpoints ---
    def add_breakpoint(self, address: int, temporary: bool = False, hardware: str | None = None,
                       size: int = 1) -> Breakpoint:
        """a breakpoint (hardware: "x" execute, "w" write, "rw" access, on 1, 2, 4 or 8 bytes; four at most)"""
        bp = self.breakpoints.get(address)
        if bp is None:
            bp = Breakpoint(address, temporary=temporary, hardware=hardware, size=size)
            if hardware and len([b for b in self.breakpoints.values() if b.hardware]) >= 4:
                raise DebuggerError(0, "four hardware breakpoints at most")
            self.breakpoints[address] = bp
            if self.process:
                self._arm(bp)
        return bp

    def remove_breakpoint(self, address: int):
        bp = self.breakpoints.pop(address, None)
        if bp is None or not self.process or self.exited:
            return
        if bp.hardware:
            for tid in self.threads:
                self._clear_hardware(tid, bp)
        elif bp.original and not any(a == address for a in self._reinsert.values()):
            self._write_raw(address, bp.original)
        for tid, a in list(self._reinsert.items()):
            if a == address:
                del self._reinsert[tid]

    def _arm(self, bp: Breakpoint):
        if bp.hardware:
            for tid in self.threads:
                self._set_hardware(tid, bp)
            return
        if not bp.original:
            bp.original = self.read(bp.address, 1)
        if len(bp.original) == 1:
            self._write_raw(bp.address, b"\xcc")

    def _slot(self, bp: Breakpoint) -> int:
        hw = sorted(a for a, b in self.breakpoints.items() if b.hardware)
        return hw.index(bp.address)

    def _program_hardware(self, tid: int):
        """the debug registers of a thread from the hardware breakpoints"""
        ctx, _ = self._context(tid)
        dr7 = ctx.Dr7 & ~0xFFFF00FF
        hw = sorted((b for b in self.breakpoints.values() if b.hardware), key=lambda b: b.address)
        for slot, bp in enumerate(hw[:4]):
            setattr(ctx, f"Dr{slot}", bp.address)
            if not bp.enabled:
                continue
            rw = {"x": 0, "w": 1, "rw": 3}[bp.hardware]
            ln = {1: 0, 2: 1, 8: 2, 4: 3}[bp.size if bp.hardware != "x" else 1]
            dr7 |= (1 << (slot * 2)) | (rw << (16 + slot * 4)) | (ln << (18 + slot * 4))
        ctx.Dr7 = dr7
        self._set_context(tid, ctx)

    def _set_hardware(self, tid: int, bp: Breakpoint):
        self._program_hardware(tid)

    def _clear_hardware(self, tid: int, bp: Breakpoint):
        self._program_hardware(tid)

    # ------------------------------------------------------------------------------------- memory ---
    def read(self, address: int, size: int) -> bytes:
        """the bytes at address (fewer where memory is not readable); breakpoints are not shown"""
        if not self.process or size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t()
        if not ReadProcessMemory(self.process, address, buf, size, ctypes.byref(got)) or got.value < size:
            # page by page, up to the first unreadable one
            out = bytearray()
            a = address
            while a < address + size:
                n = min(0x1000 - (a & 0xFFF), address + size - a)
                piece = ctypes.create_string_buffer(n)
                if not ReadProcessMemory(self.process, a, piece, n, ctypes.byref(got)):
                    break
                out += piece.raw[:got.value]
                a += n
            data = bytes(out)
        else:
            data = buf.raw
        # what breakpoints hide
        if self.breakpoints:
            data = bytearray(data)
            for a, bp in self.breakpoints.items():
                if bp.original and address <= a < address + len(data) and not bp.hardware:
                    if not any(r == a for r in self._reinsert.values()):
                        data[a - address] = bp.original[0]
            data = bytes(data)
        return data

    def write(self, address: int, data: bytes):
        """write into the process (under a breakpoint: the original byte changes)"""
        data = bytearray(data)
        for a, bp in self.breakpoints.items():
            if bp.original and not bp.hardware and address <= a < address + len(data):
                bp.original = bytes([data[a - address]])
                if not any(r == a for r in self._reinsert.values()):
                    data[a - address] = 0xCC
        self._write_raw(address, bytes(data))

    def _write_raw(self, address: int, data: bytes):
        got = ctypes.c_size_t()
        _check(WriteProcessMemory(self.process, address, data, len(data), ctypes.byref(got)),
               f"cannot write at {address:#x}")
        FlushInstructionCache(self.process, address, len(data))

    def read_pointer(self, address: int) -> int:
        size = 4 if self.wow64 else 8
        data = self.read(address, size)
        return int.from_bytes(data, "little") if len(data) == size else 0

    def memory_map(self) -> list[tuple[int, int, str, str]]:
        """(start, size, rights, what) of the committed regions"""
        out = []
        mbi = MEMORY_BASIC_INFORMATION()
        a = 0
        limit = 0x7FFFFFFF if self.wow64 else 0x7FFFFFFFFFFF
        while a < limit and VirtualQueryEx(self.process, a, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            start = mbi.BaseAddress or 0
            size = mbi.RegionSize
            if mbi.State == MEM_COMMIT:
                mod = self.module_at(start)
                out.append((start, size, PAGE_NAMES.get(mbi.Protect & 0xFF, f"{mbi.Protect:#x}"),
                            mod.name if mod else ""))
            a = start + size
            if size == 0:
                break
        return out

    # ---------------------------------------------------------------------------------- registers ---
    def current_thread(self) -> int:
        ev = getattr(self, "last", None)
        if ev is not None and ev.thread in self.threads:
            return ev.thread
        return self.main_thread if self.main_thread in self.threads else next(iter(self.threads), 0)

    def _context(self, tid: int):
        """(context, dr6) of a thread"""
        h = self.threads[tid]
        if self.wow64:
            ctx = CONTEXT32()
            ctx.ContextFlags = CONTEXT_I386 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_DEBUG
            _check(Wow64GetThreadContext(h, ctypes.byref(ctx)), "Wow64GetThreadContext")
            return ctx, ctx.Dr6
        buf = ctypes.create_string_buffer(ctypes.sizeof(CONTEXT64) + 16)
        addr = (ctypes.addressof(buf) + 15) & ~15          # CONTEXT is 16-byte aligned
        ctx = CONTEXT64.from_address(addr)
        ctx._keep = buf
        ctx.ContextFlags = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_DEBUG
        _check(GetThreadContext(h, addr), "GetThreadContext")
        return ctx, ctx.Dr6

    def _set_context(self, tid: int, ctx):
        h = self.threads[tid]
        if self.wow64:
            _check(Wow64SetThreadContext(h, ctypes.byref(ctx)), "Wow64SetThreadContext")
        else:
            _check(SetThreadContext(h, ctypes.addressof(ctx)), "SetThreadContext")

    def registers(self, thread: int | None = None) -> dict[str, int]:
        tid = thread or self.current_thread()
        ctx, _ = self._context(tid)
        names = REGS32 if self.wow64 else REGS64
        return {n: getattr(ctx, "EFlags" if n == "eflags" else n.capitalize()) for n in names}

    def set_register(self, name: str, value: int, thread: int | None = None):
        tid = thread or self.current_thread()
        ctx, _ = self._context(tid)
        setattr(ctx, "EFlags" if name == "eflags" else name.capitalize(), value)
        self._set_context(tid, ctx)

    def ip(self, thread: int | None = None) -> int:
        ctx, _ = self._context(thread or self.current_thread())
        return ctx.Eip if self.wow64 else ctx.Rip

    def sp(self, thread: int | None = None) -> int:
        ctx, _ = self._context(thread or self.current_thread())
        return ctx.Esp if self.wow64 else ctx.Rsp

    def _set_ip(self, tid, address):
        ctx, _ = self._context(tid)
        if self.wow64:
            ctx.Eip = address
        else:
            ctx.Rip = address
        self._set_context(tid, ctx)

    def _set_trap(self, tid):
        ctx, _ = self._context(tid)
        ctx.EFlags |= TRAP_FLAG
        self._set_context(tid, ctx)

    def _set_resume_flag(self, tid):
        ctx, _ = self._context(tid)
        ctx.EFlags |= 0x10000          # RF: the execute breakpoint does not fire again at once
        self._set_context(tid, ctx)

    def _clear_dr6(self, tid):
        ctx, _ = self._context(tid)
        ctx.Dr6 = 0
        self._set_context(tid, ctx)

    # ------------------------------------------------------------------------------------ modules ---
    def module_at(self, address: int) -> Module | None:
        for m in self.modules.values():
            if m.base <= address < m.base + max(m.size, 1):
                return m
        return None

    def describe(self, address: int) -> str:
        m = self.module_at(address)
        return f"{m.name}+{address - m.base:x}" if m else f"{address:#x}"

    def _image_size(self, base: int) -> int:
        head = self.read(base, 0x400)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return 0
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if pe + 0x58 > len(head):
            return 0
        return struct.unpack_from("<I", head, pe + 0x50)[0]      # OptionalHeader.SizeOfImage

    def _entry_point(self, base: int) -> int:
        head = self.read(base, 0x400)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return 0
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        rva = struct.unpack_from("<I", head, pe + 0x28)[0]       # OptionalHeader.AddressOfEntryPoint
        return base + rva if rva else 0

    def stack(self, count: int = 32, thread: int | None = None) -> list[tuple[int, int]]:
        """(address, value) of the words at the top of the stack"""
        sp = self.sp(thread)
        size = 4 if self.wow64 else 8
        data = self.read(sp, count * size)
        return [(sp + i, int.from_bytes(data[i:i + size], "little")) for i in range(0, len(data) - size + 1, size)]

    # ----------------------------------------------------------------------------------- decoding ---
    def _decode(self, address: int) -> tuple[int, bool]:
        """(size, is a call) of the instruction at address, from the process' memory"""
        import pypcode
        lang = "x86:LE:32:default" if self.wow64 else "x86:LE:64:default"
        if getattr(self, "_ctx_lang", None) != lang:
            self._ctx = pypcode.Context(lang)
            self._ctx_lang = lang
        code = self.read(address, 16)
        try:
            tx = self._ctx.translate(code, address, 0, 0, 1)
        except Exception:
            return 1, False
        size = tx.ops[0].inputs[0].size if tx.ops else 1
        is_call = any(op.opcode in (pypcode.OpCode.CALL, pypcode.OpCode.CALLIND) for op in tx.ops)
        return size, is_call


def _handle_path(handle) -> str:
    if not handle:
        return ""
    buf = ctypes.create_unicode_buffer(1024)
    n = GetFinalPathNameByHandleW(handle, buf, 1024, 0)
    if not n:
        return ""
    path = buf.value
    return path[4:] if path.startswith("\\\\?\\") else path
