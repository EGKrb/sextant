"""Instructions of a binary through Ghidra's SLEIGH (pypcode): their text, and their control flow and references
read from their p-code, the same way for every processor Ghidra knows.

    proc = Processor(binary)
    insn = proc.decode(address)     # an Insn, or None for invalid code
"""
from __future__ import annotations

from dataclasses import dataclass, field

import pypcode

OP = pypcode.OpCode

# kinds of control flow
SEQ, JUMP, CJUMP, CALL, RET, IJUMP, ICALL, INVALID = "seq", "jump", "cjump", "call", "ret", "ijump", "icall", "invalid"


@dataclass(slots=True)
class Insn:
    address: int
    size: int                  # bytes up to the next instruction (with a delay slot: both)
    mnemonic: str
    operands: str
    kind: str = SEQ
    targets: list[int] = field(default_factory=list)   # branch / call targets known statically
    refs: list[int] = field(default_factory=list)      # addresses of the image its operands name (data or code)
    delay: int = 0                                     # the delay slot's address (MIPS, SPARC...)
    length: int = 0                                    # its own bytes (size without the delay slot)
    conditional: bool = False                          # a return or jump that may not happen (ARM bxne, IT)
    pic_refs: list[int] = field(default_factory=list)  # refs made from the PIC base register (i386)

    @property
    def end(self):
        return self.address + self.size

    @property
    def falls_through(self):
        return self.conditional or self.kind not in (JUMP, RET, IJUMP, INVALID)

    def text(self):
        return f"{self.mnemonic} {self.operands}".strip()


class Processor:
    """the binary's processor: decoding, cached per address"""

    MAX = 64   # bytes read for one instruction and its delay slot

    def __init__(self, binary, thumb_default: bool = False):
        self.binary = binary
        self.ctx = pypcode.Context(binary.language)
        self.thumb = None
        if binary.processor == "ARM":
            # a second context for Thumb code (TMode = 1)
            try:
                self.thumb = pypcode.Context(binary.language)
                self.thumb.setVariableDefault("TMode", 1)
            except Exception:
                self.thumb = None
        self.thumb_default = thumb_default and self.thumb is not None
        self.pointer_size = binary.bits // 8
        self.cache: dict[tuple[int, bool], Insn | None] = {}
        self.registers = {(v.space.name, v.offset, v.size): name for name, v in self.ctx.registers.items()}
        # i386 position-independent code: EBX + constant is an address of the image
        ebx = self.ctx.registers.get("EBX")
        self.pic = (ebx.offset, binary.pic_base) if ebx is not None and getattr(binary, "pic_base", None) else None

    def _context(self, thumb: bool):
        return self.thumb if thumb and self.thumb is not None else self.ctx

    def decode(self, address: int, thumb: bool | None = None) -> Insn | None:
        thumb = self.thumb_default if thumb is None else thumb
        key = (address, thumb)
        if key in self.cache:
            return self.cache[key]
        insn = self._decode(address, thumb)
        self.cache[key] = insn
        return insn

    def _decode(self, address: int, thumb: bool) -> Insn | None:
        b = self.binary
        if not b.is_mapped(address):
            return None
        ctx = self._context(thumb)
        code = b.read(address, self.MAX)
        try:
            dx = ctx.disassemble(code, address, 0, 0, 2)
            tx = ctx.translate(code, address, 0, 0, 1)
        except (pypcode.BadDataError, pypcode.UnimplError, pypcode.DecoderError, pypcode.LowlevelError):
            return None
        if not dx.instructions or not tx.ops:
            return None
        first = dx.instructions[0]
        insn = Insn(address, first.length, first.mnem.lower(), first.body, length=first.length)
        # the instructions this p-code covers (a branch and its delay slot)
        imark = tx.ops[0]
        covered = [v.offset for v in imark.inputs] if imark.opcode == OP.IMARK else [address]
        if len(covered) > 1:
            insn.delay = covered[1]
            slot = next((i for i in dx.instructions if i.addr.offset == covered[1]), None)
            insn.size = (covered[1] - address) + (slot.length if slot else first.length)
        skip = False        # a conditional branch inside the p-code: what follows may not happen
        for op in tx.ops[1:]:
            opc = op.opcode
            if opc == OP.IMARK:
                break
            if opc in (OP.BRANCH, OP.CBRANCH, OP.CALL):
                dest = op.inputs[0]
                if dest.space.name == "const":    # a branch inside the instruction's own p-code
                    skip = skip or opc == OP.CBRANCH
                    continue
                target = dest.offset
                if opc == OP.CBRANCH and target == address + first.length and not insn.delay:
                    skip = True                    # the instruction's own condition (ARM IT blocks, bxne)
                    continue
                if opc == OP.CALL:
                    insn.kind = CALL
                elif opc == OP.CBRANCH:
                    if insn.kind not in (CALL,):
                        insn.kind = CJUMP
                else:
                    insn.kind = JUMP if insn.kind != CJUMP else CJUMP
                if target not in insn.targets:
                    insn.targets.append(target)
            elif opc == OP.BRANCHIND:
                insn.kind = IJUMP
                insn.conditional = skip
            elif opc == OP.CALLIND:
                insn.kind = ICALL
            elif opc == OP.RETURN:
                insn.kind = RET
                insn.conditional = skip
            if opc == OP.INT_ADD and self.pic and len(op.inputs) == 2:
                regs = [v for v in op.inputs if v.space.name == "register" and v.offset == self.pic[0] and v.size == 4]
                consts = [v for v in op.inputs if v.space.name == "const"]
                if regs and consts:
                    r = (self.pic[1] + consts[0].offset) & 0xFFFFFFFF
                    if b.is_mapped(r) and r not in insn.refs:
                        insn.refs.append(r)
                        insn.pic_refs.append(r)
                    continue
            # constants and direct memory operands that name the image
            for v in list(op.inputs) + ([op.output] if op.output is not None else []):
                name = v.space.name
                if name == "const" and v.size >= min(4, self.pointer_size) and v.offset >= 0x1000 and b.is_mapped(v.offset):
                    if v.offset not in insn.refs and v.offset not in insn.targets:
                        insn.refs.append(v.offset)
                elif name == "ram" and opc not in (OP.BRANCH, OP.CBRANCH, OP.CALL) and b.is_mapped(v.offset):
                    if v.offset not in insn.refs:
                        insn.refs.append(v.offset)
        # the return address a call pushes (x86) is not a reference
        if insn.end in insn.refs and insn.kind in (CALL, ICALL):
            insn.refs.remove(insn.end)
        return insn

    def registers_used(self, address: int, thumb: bool = False) -> tuple[set, set]:
        """(registers read, registers written) by the instruction at address, as (offset, size) pairs"""
        b = self.binary
        try:
            tx = self._context(thumb).translate(b.read(address, self.MAX), address, 0, 0, 1)
        except Exception:
            return set(), set()
        reads, writes = set(), set()
        for op in tx.ops[1:]:
            if op.opcode == OP.IMARK:
                break
            for v in op.inputs:
                if v.space.name == "register":
                    reads.add(v.offset)
            if op.output is not None and op.output.space.name == "register":
                writes.add(op.output.offset)
        return reads, writes

    def register_name(self, space: str, offset: int, size: int) -> str:
        return self.registers.get((space, offset, size), f"{space}:{offset:x}")
