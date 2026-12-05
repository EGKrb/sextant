"""Binary diffing (patch diffing): which functions of two versions of a program are the same, which changed and
how (basic blocks, instructions, decompiled C), which were added or removed.

    d = diff.compare(Program.open("v1.dll"), Program.open("v2.dll"))
    for m in d.changed(): print(m.old_name, m.new_name, f"{m.similarity:.0%}")
    print(d.instruction_diff(m)); print(d.c_diff(m))
    d.port_names()                      # the old version's names, comments and prototypes onto the new one

Functions are matched in stages, from the surest to the loosest; a stage only pairs functions its key makes
unique on both sides:
  name        the same name (symbols, exports, the user's names)
  bytes       the same bytes, the bytes that depend on the link masked
  code        the same instructions, addresses left out
  strings     the same strings and imports used
  structure   the same number of blocks, edges and calls, the same instructions in any order
  call graph  the callees and callers of matched functions, in the same places
  similar     the most similar remaining code (instructions in order), at least MIN_SIMILAR
  code order  the same code repeated as many times on both sides, in address order
  address order  what lies between two matched functions on both sides, in the same order, when alike
"""
from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass, field

MIN_SIMILAR = 0.55          # the loosest stage pairs functions at least this alike
_HEX = re.compile(r"0x[0-9a-fA-F]{4,}")


# --------------------------------------------------------------------------------------------- features ---
@dataclass
class FunctionInfo:
    start: int
    name: str
    auto: bool                         # the name was made up (sub_...)
    size: int
    blocks: int
    edges: int
    insns: list                        # addresses in order
    code: list[str]                    # each instruction, addresses left out
    mnemonics: list[str]
    calls: list[int]                   # functions called, in address order
    imports: list[str]                 # imports called
    strings: list[str]
    bytes_hash: str = ""
    code_hash: str = ""
    strings_hash: str = ""
    structure_hash: str = ""


def normalize(program, operands: str) -> str:
    """operands without the addresses of the program (they move between versions); other constants stay"""
    b = program.binary

    def repl(mo):
        v = int(mo.group(0), 16)
        # an address, or an offset from the image base (x64 code indexes tables from the base: [r12+rcx*4+rva])
        if b.is_mapped(v) or (v >= 0x1000 and b.base and b.is_mapped(b.base + v)):
            return "A"
        return mo.group(0)
    return _NUM.sub(repl, operands)


_NUM = re.compile(r"0x[0-9a-fA-F]+")


def _hash(*parts) -> str:
    h = hashlib.sha1()
    for p in parts:
        h.update(repr(p).encode("utf-8", "replace"))
    return h.hexdigest()


def features(program) -> dict[int, FunctionInfo]:
    """the features of every function of a program"""
    from .signatures import function_bytes, is_auto_name
    a = program.analysis
    b = program.binary
    slots = {i.slot: i.name for i in b.imports}
    out = {}
    for f in program.functions():
        addrs = sorted(x for blk in f.blocks.values() for x in blk.insns if x in a.insns)
        if not addrs:
            continue
        code, mnems, calls, imports, strings = [], [], [], [], []
        for x in addrs:
            insn = a.insns[x]
            mnems.append(insn.mnemonic)
            code.append(f"{insn.mnemonic} {normalize(program, insn.operands)}")
            for r in insn.refs:
                if r in slots:
                    imports.append(slots[r])
                s = a.strings.get(r)
                if s is not None:
                    strings.append(s.text)
            if insn.kind in ("call", "jump", "icall"):
                for t in insn.targets:
                    g = a.functions.get(t)
                    if g is not None and t != f.start:
                        if g.thunk_of:
                            imports.append(g.thunk_of)
                        elif insn.kind != "jump" or not f.start <= t < f.end:
                            calls.append(t)
        name = program.name_of(f.start) or f.name
        info = FunctionInfo(f.start, name, is_auto_name(name), f.end - f.start, len(f.blocks),
                            sum(len(blk.succs) for blk in f.blocks.values()), addrs, code, mnems, calls,
                            imports, strings)
        got = function_bytes(program, f)
        if got is not None:
            data, mask = got
            info.bytes_hash = _hash(bytes(x if k else 0 for x, k in zip(data, mask)), bytes(mask))
        info.code_hash = _hash(code)
        if strings or imports:
            info.strings_hash = _hash(sorted(set(strings)), sorted(set(imports)))
        info.structure_hash = _hash(info.blocks, info.edges, len(calls), sorted(mnems))
        out[f.start] = info
    return out


# -------------------------------------------------------------------------------------------- matching ---
@dataclass
class Match:
    old: int
    new: int
    old_name: str
    new_name: str
    stage: str                       # how the pair was found
    similarity: float = 1.0          # 1.0: the same code
    identical: bool = True


@dataclass
class Diff:
    old_program: object
    new_program: object
    old_info: dict[int, FunctionInfo]
    new_info: dict[int, FunctionInfo]
    matches: list[Match] = field(default_factory=list)
    removed: list[int] = field(default_factory=list)      # functions of the old version only
    added: list[int] = field(default_factory=list)        # functions of the new version only

    # ----------------------------------------------------------------------------------- queries ---
    def changed(self) -> list[Match]:
        """the matched functions whose code changed, least alike first"""
        return sorted((m for m in self.matches if not m.identical), key=lambda m: (m.similarity, m.old))

    def identical(self) -> list[Match]:
        return [m for m in self.matches if m.identical]

    def by_old(self, address: int) -> Match | None:
        return next((m for m in self.matches if m.old == address), None)

    def by_new(self, address: int) -> Match | None:
        return next((m for m in self.matches if m.new == address), None)

    @property
    def similarity(self) -> float:
        """how alike the two programs are: the matched functions' similarity weighted by their size, over all"""
        total = sum(i.size for i in self.old_info.values()) + sum(i.size for i in self.new_info.values())
        if not total:
            return 1.0
        same = sum(m.similarity * (self.old_info[m.old].size + self.new_info[m.new].size) for m in self.matches)
        return same / total

    def summary(self) -> dict:
        return {"old functions": len(self.old_info), "new functions": len(self.new_info),
                "identical": len(self.identical()), "changed": len(self.changed()),
                "removed": len(self.removed), "added": len(self.added),
                "similarity": round(self.similarity, 4)}

    # ------------------------------------------------------------------------------------ details ---
    def instruction_diff(self, m: Match) -> list[tuple[str, str | None, str | None, int | None, int | None]]:
        """the two functions' instructions aligned: (op, old text, new text, old address, new address), op is
        "same", "changed", "removed" or "added" (addresses are left out of the comparison)"""
        oi, ni = self.old_info[m.old], self.new_info[m.new]
        ol, nl = self.old_program.listing(), self.new_program.listing()
        otext = [self._insn_text(self.old_program, ol, x) for x in oi.insns]
        ntext = [self._insn_text(self.new_program, nl, x) for x in ni.insns]
        rows = []
        sm = difflib.SequenceMatcher(None, oi.code, ni.code, autojunk=False)
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op == "equal":
                for k in range(i2 - i1):
                    rows.append(("same", otext[i1 + k], ntext[j1 + k], oi.insns[i1 + k], ni.insns[j1 + k]))
            elif op == "replace":
                for k in range(max(i2 - i1, j2 - j1)):
                    o = i1 + k if i1 + k < i2 else None
                    n = j1 + k if j1 + k < j2 else None
                    kind = "changed" if o is not None and n is not None else "removed" if o is not None else "added"
                    rows.append((kind, otext[o] if o is not None else None, ntext[n] if n is not None else None,
                                 oi.insns[o] if o is not None else None, ni.insns[n] if n is not None else None))
            elif op == "delete":
                for k in range(i1, i2):
                    rows.append(("removed", otext[k], None, oi.insns[k], None))
            else:
                for k in range(j1, j2):
                    rows.append(("added", None, ntext[k], None, ni.insns[k]))
        return rows

    @staticmethod
    def _insn_text(program, listing, address) -> str:
        insn = program.analysis.insns[address]
        return f"{insn.mnemonic} {listing.operands(insn)}".strip()

    def block_diff(self, m: Match) -> tuple[dict[int, str], dict[int, str]]:
        """the state of each basic block of both functions: "same", "changed", "removed" (old) / "added" (new)"""
        of = self.old_program.analysis.functions[m.old]
        nf = self.new_program.analysis.functions[m.new]

        def key(program, blk):
            return tuple(f"{program.analysis.insns[x].mnemonic} {normalize(program, program.analysis.insns[x].operands)}"
                         for x in blk.insns if x in program.analysis.insns)
        okeys = {s: key(self.old_program, b) for s, b in of.blocks.items()}
        nkeys = {s: key(self.new_program, b) for s, b in nf.blocks.items()}
        ostate = {s: "removed" for s in okeys}
        nstate = {s: "added" for s in nkeys}
        pairs = {}
        # the same code, unique on both sides
        ocount, ncount = {}, {}
        for s, k in okeys.items():
            ocount.setdefault(k, []).append(s)
        for s, k in nkeys.items():
            ncount.setdefault(k, []).append(s)
        for k, ol in ocount.items():
            nl = ncount.get(k)
            if nl and len(ol) == 1 and len(nl) == 1:
                pairs[ol[0]] = nl[0]
        # the entry, then successors of paired blocks in the same position
        if m.old in okeys and m.new in nkeys and m.old not in pairs and m.new not in pairs.values():
            pairs[m.old] = m.new
        changed = True
        while changed:
            changed = False
            for o, n in list(pairs.items()):
                osucc = [s for s in of.blocks[o].succs if s in okeys]
                nsucc = [s for s in nf.blocks[n].succs if s in nkeys]
                if len(osucc) == len(nsucc):
                    for a, b in zip(osucc, nsucc):
                        if a not in pairs and b not in pairs.values():
                            pairs[a] = b
                            changed = True
        for o, n in pairs.items():
            same = okeys[o] == nkeys[n]
            ostate[o] = nstate[n] = "same" if same else "changed"
        return ostate, nstate

    def c_diff(self, m: Match) -> list[str]:
        """a unified diff of the two functions' decompiled C (the names of matched functions made common, the
        other addresses left out)"""
        old = self._normalized_c(self.old_program, m.old, True)
        new = self._normalized_c(self.new_program, m.new, False)
        return list(difflib.unified_diff(old.splitlines(), new.splitlines(), f"old {m.old_name}",
                                         f"new {m.new_name}", lineterm="", n=3))

    def _normalized_c(self, program, address, old: bool) -> str:
        text = program.decompile(address)
        common = {m.old_name for m in self.matches}           # matched functions: the old version's names
        rename = {m.new_name: m.old_name for m in self.matches if m.new_name != m.old_name} if not old else {}
        # functions of one side only: their made-up names could be the other side's names of other functions
        only = (self.removed, self.old_info) if old else (self.added, self.new_info)
        for a in only[0]:
            n = only[1][a].name
            if only[1][a].auto:
                rename[n] = ("old_" if old else "new_") + n
                common.add(rename[n])
        word = re.compile(r"\b[A-Za-z_][A-Za-z0-9_@?$]*\b")
        auto = re.compile(r"(?:sub|FUN|LAB|loc|unk|DAT|PTR|off)_[0-9a-fA-F]+")

        def name(mo):
            w = rename.get(mo.group(0), mo.group(0))
            return "ADDR" if auto.fullmatch(w) and w not in common else w
        text = word.sub(name, text)
        text = re.sub(r"\b[a-z]{1,3}Ram[0-9a-fA-F]+\b", "ADDR", text)
        return _HEX.sub("ADDR", text)

    # ----------------------------------------------------------------------------------- porting ---
    def port_names(self, comments: bool = True, prototypes: bool = True, overwrite: bool = False) -> int:
        """give the new version the old one's names (those that are not made up), function comments and
        prototypes of the matched functions; returns how many functions got something"""
        from .signatures import is_auto_name
        old, new = self.old_program, self.new_program
        count = 0
        for m in self.matches:
            got = False
            name = old.name_of(m.old)
            if name and not is_auto_name(name) and (overwrite or is_auto_name(new.name_of(m.new))) and \
                    name != new.name_of(m.new):
                new.db.set_name(m.new, name)
                got = True
            if comments:
                for kind in ("func", "pre", "repeat"):
                    c = old.comment(m.old, kind)
                    if c and (overwrite or not new.comment(m.new, kind)):
                        new.db.set_comment(m.new, c, kind)
                        got = True
            if prototypes:
                decl = old.prototypes().get(m.old)
                if decl and (overwrite or m.new not in new.prototypes()):
                    new.db.set_prototype(m.new, decl)
                    got = True
            count += got
        if count:
            new._changed()
        return count

    # ------------------------------------------------------------------------------------ export ---
    def to_json(self) -> dict:
        def fn(program, info):
            return {"address": f"{info.start:#x}", "name": info.name, "size": info.size, "blocks": info.blocks}
        return {"old": self.old_program.binary.path, "new": self.new_program.binary.path, "summary": self.summary(),
                "matches": [{"old": f"{m.old:#x}", "new": f"{m.new:#x}", "old_name": m.old_name,
                             "new_name": m.new_name, "stage": m.stage, "similarity": round(m.similarity, 4),
                             "identical": m.identical} for m in sorted(self.matches, key=lambda m: m.old)],
                "removed": [fn(self.old_program, self.old_info[a]) for a in self.removed],
                "added": [fn(self.new_program, self.new_info[a]) for a in self.added]}


def similarity(a: FunctionInfo, b: FunctionInfo) -> float:
    """how alike two functions are: their instructions in order, their shape (blocks, edges, calls)"""
    if a.code_hash == b.code_hash:
        return 1.0
    sm = difflib.SequenceMatcher(None, a.mnemonics[:2000], b.mnemonics[:2000], autojunk=False)
    seq = sm.ratio()
    code = difflib.SequenceMatcher(None, a.code[:2000], b.code[:2000], autojunk=False).ratio() \
        if seq > 0.3 else 0.0

    def close(x, y):
        return 1.0 if x == y else min(x, y) / max(x, y) if max(x, y) else 1.0
    shape = (close(a.blocks, b.blocks) + close(a.edges, b.edges) + close(len(a.calls), len(b.calls))) / 3
    return 0.45 * seq + 0.35 * code + 0.2 * shape


def compare(old, new, progress=None) -> Diff:
    """match the functions of two programs (two versions of one, usually)"""
    say = progress or (lambda text: None)
    say("features of the old version...")
    oi = features(old)
    say("features of the new version...")
    ni = features(new)
    d = Diff(old, new, oi, ni)
    matched_old: dict[int, Match] = {}
    matched_new: dict[int, Match] = {}

    def pair(o, n, stage, sim=None):
        s = similarity(oi[o], ni[n]) if sim is None else sim
        m = Match(o, n, oi[o].name, ni[n].name, stage, s, oi[o].code_hash == ni[n].code_hash)
        if m.identical:
            m.similarity = 1.0
        d.matches.append(m)
        matched_old[o] = m
        matched_new[n] = m

    def by_key(stage, key):
        okeys, nkeys = {}, {}
        for a, i in oi.items():
            if a not in matched_old:
                k = key(i)
                if k:
                    okeys.setdefault(k, []).append(a)
        for a, i in ni.items():
            if a not in matched_new:
                k = key(i)
                if k:
                    nkeys.setdefault(k, []).append(a)
        count = 0
        for k, ol in okeys.items():
            nl = nkeys.get(k)
            if nl and len(ol) == 1 and len(nl) == 1:
                pair(ol[0], nl[0], stage)
                count += 1
        return count

    say("matching by name, bytes, code, strings, structure...")
    by_key("name", lambda i: None if i.auto else i.name)
    by_key("bytes", lambda i: i.bytes_hash if len(i.insns) >= 3 else None)
    by_key("code", lambda i: i.code_hash if len(i.insns) >= 3 else None)
    by_key("strings", lambda i: i.strings_hash)
    by_key("structure", lambda i: i.structure_hash if len(i.insns) >= 6 else None)
    say("matching through the call graph...")
    _call_graph(d, oi, ni, matched_old, matched_new, pair)
    say("matching the most similar code...")
    _similar(oi, ni, matched_old, matched_new, pair)
    _call_graph(d, oi, ni, matched_old, matched_new, pair)
    # what remains: tiny functions the same in both, unique ones then repeated ones in address order
    by_key("code", lambda i: i.code_hash)
    _same_code_in_order(oi, ni, matched_old, matched_new, pair)
    _address_order(oi, ni, matched_old, matched_new, pair)
    _call_graph(d, oi, ni, matched_old, matched_new, pair)
    d.removed = sorted(a for a in oi if a not in matched_old)
    d.added = sorted(a for a in ni if a not in matched_new)
    say(f"{len(d.matches)} functions matched, {len(d.changed())} changed, {len(d.removed)} removed, "
        f"{len(d.added)} added")
    return d


def _callers(info: dict[int, FunctionInfo]) -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    for a, i in info.items():
        for c in i.calls:
            out.setdefault(c, []).append(a)
    return out


def _call_graph(d, oi, ni, matched_old, matched_new, pair):
    """the callees (and callers) of matched functions: those in the same position, or the most alike of
    them when they are as many on both sides"""
    ocallers, ncallers = _callers(oi), _callers(ni)
    changed = True
    while changed:
        changed = False
        for m in list(d.matches):
            for olist, nlist in ((oi[m.old].calls, ni[m.new].calls),
                                 (sorted(set(ocallers.get(m.old, ()))), sorted(set(ncallers.get(m.new, ()))))):
                ol = [a for a in dict.fromkeys(olist) if a in oi and a not in matched_old]
                nl = [a for a in dict.fromkeys(nlist) if a in ni and a not in matched_new]
                if not ol or not nl:
                    continue
                if len(ol) == len(nl):
                    for a, b in zip(ol, nl):
                        if a in matched_old or b in matched_new:
                            continue
                        s = similarity(oi[a], ni[b])
                        if s >= MIN_SIMILAR:
                            pair(a, b, "call graph", s)
                            changed = True
                else:
                    for a in ol:
                        scored = sorted(((similarity(oi[a], ni[b]), b) for b in nl if b not in matched_new),
                                        reverse=True)
                        if scored and scored[0][0] >= 0.8 and (len(scored) == 1 or scored[1][0] < scored[0][0] - 0.1):
                            pair(a, scored[0][1], "call graph", scored[0][0])
                            changed = True


def _same_code_in_order(oi, ni, matched_old, matched_new, pair):
    """functions with the same code found as many times on both sides (small helpers, stubs): in address
    order"""
    og, ng = {}, {}
    for a, i in oi.items():
        if a not in matched_old:
            og.setdefault(i.code_hash, []).append(a)
    for b, i in ni.items():
        if b not in matched_new:
            ng.setdefault(i.code_hash, []).append(b)
    for k, ol in og.items():
        nl = ng.get(k)
        if nl and len(ol) == len(nl) > 1:
            for a, b in zip(sorted(ol), sorted(nl)):
                pair(a, b, "code order")


def _address_order(oi, ni, matched_old, matched_new, pair):
    """between two matched functions, the functions left over on both sides, in the same order, when they
    look alike (compilers keep the order of a source file)"""
    olist, nlist = sorted(oi), sorted(ni)
    opos = {a: i for i, a in enumerate(olist)}
    npos = {a: i for i, a in enumerate(nlist)}
    anchors = sorted((opos[m.old], npos[m.new]) for m in list(matched_old.values()))
    for (o1, n1), (o2, n2) in zip(anchors, anchors[1:]):
        if o2 <= o1 + 1 or n2 <= n1 + 1 or n2 < n1:
            continue
        ogap = [olist[i] for i in range(o1 + 1, o2) if olist[i] not in matched_old]
        ngap = [nlist[i] for i in range(n1 + 1, n2) if nlist[i] not in matched_new]
        if not ogap or len(ogap) != len(ngap):
            continue
        for a, b in zip(ogap, ngap):
            s = similarity(oi[a], ni[b])
            if s >= MIN_SIMILAR:
                pair(a, b, "address order", s)


def _grams(mnemonics: list[str]) -> set[int]:
    return {hash(tuple(mnemonics[i:i + 4])) for i in range(max(len(mnemonics) - 3, 1))}


def _similar(oi, ni, matched_old, matched_new, pair):
    """the remaining functions, most alike first: candidates share runs of instructions (an index on them)"""
    index: dict[int, list[int]] = {}
    for b, i in ni.items():
        if b not in matched_new and len(i.mnemonics) >= 4:
            for g in _grams(i.mnemonics):
                index.setdefault(g, []).append(b)
    scored = []
    for a, i in oi.items():
        if a in matched_old or len(i.mnemonics) < 4:
            continue
        grams = _grams(i.mnemonics)
        votes: dict[int, int] = {}
        for g in grams:
            for b in index.get(g, ()):
                votes[b] = votes.get(b, 0) + 1
        for b, v in sorted(votes.items(), key=lambda x: -x[1])[:8]:
            if v < max(2, len(grams) * 0.2):
                continue
            j = ni[b]
            if not 0.5 <= len(i.mnemonics) / len(j.mnemonics) <= 2.0:
                continue
            s = similarity(i, j)
            if s >= MIN_SIMILAR:
                scored.append((s, a, b))
    for s, a, b in sorted(scored, reverse=True):
        if a not in matched_old and b not in matched_new:
            pair(a, b, "similar", s)


# ------------------------------------------------------------------------------------------ HTML report ---
def html_report(d: Diff, decompile: bool = True, limit: int = 200, progress=None) -> str:
    """a self-contained HTML page: the summary, the changed functions least alike first, the functions added
    and removed, and for each changed function its instructions side by side and its decompiled C diff"""
    import html
    import os
    esc = html.escape
    s = d.summary()
    changed = d.changed()
    old_name = os.path.basename(d.old_program.binary.path)
    new_name = os.path.basename(d.new_program.binary.path)
    out = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sextant diff: {esc(old_name)} / {esc(new_name)}</title>
<style>
:root {{ --bg: #ffffff; --fg: #1d2330; --muted: #5d6776; --line: #d9dee7; --card: #f5f7fa;
  --same: transparent; --chg: #fff3c4; --add: #d9f5dd; --rem: #fde0e0; --accent: #1f4f99; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg: #14171c; --fg: #e3e7ee; --muted: #9aa4b2; --line: #2c333d;
  --card: #1c2128; --chg: #4a3f12; --add: #163b22; --rem: #4a1d1d; --accent: #8ab4ff; }} }}
body {{ background: var(--bg); color: var(--fg); font: 14px/1.45 system-ui, sans-serif; margin: 0 auto;
  padding: 16px; max-width: 1400px; }}
h1 {{ font-size: 20px; margin: 0 0 4px; }} h2 {{ font-size: 16px; margin: 28px 0 8px; }}
h3 {{ font-size: 14px; margin: 22px 0 6px; font-family: ui-monospace, Consolas, monospace; }}
.muted {{ color: var(--muted); }} a {{ color: var(--accent); }}
.cards {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }}
.card {{ background: var(--card); border: 1px solid var(--line); border-radius: 6px; padding: 8px 12px; min-width: 110px; }}
.card b {{ display: block; font-size: 20px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
th, td {{ border-bottom: 1px solid var(--line); padding: 3px 6px; text-align: left; vertical-align: top; }}
td.mono, pre, .code td {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; }}
.scroll {{ overflow-x: auto; }}
.code td {{ white-space: pre; border: 0; padding: 0 6px; }}
tr.changed td {{ background: var(--chg); }} tr.added td {{ background: var(--add); }}
tr.removed td {{ background: var(--rem); }}
pre.cdiff {{ background: var(--card); border: 1px solid var(--line); padding: 8px; overflow-x: auto; }}
.cdiff span {{ display: block; min-height: 1.3em; }}
.cdiff .a {{ background: var(--add); }} .cdiff .r {{ background: var(--rem); }}
.bar {{ display: inline-block; height: 8px; background: var(--accent); border-radius: 2px; vertical-align: middle; }}
</style></head><body>
<h1>{esc(old_name)} &rarr; {esc(new_name)}</h1>
<div class="muted">{esc(d.old_program.binary.path)} &rarr; {esc(d.new_program.binary.path)} &middot; Sextant</div>
<div class="cards">
<div class="card"><b>{s['similarity']:.1%}</b>similarity</div>
<div class="card"><b>{s['identical']}</b>identical</div>
<div class="card"><b>{s['changed']}</b>changed</div>
<div class="card"><b>{s['removed']}</b>removed</div>
<div class="card"><b>{s['added']}</b>added</div>
<div class="card"><b>{s['old functions']} / {s['new functions']}</b>functions</div>
</div>
<h2>Changed functions</h2><div class="scroll"><table><tr><th>Similarity</th><th>Old</th><th>New</th>
<th>Matched by</th><th>Blocks</th><th>Instructions</th></tr>"""]
    for i, m in enumerate(changed):
        oi, ni = d.old_info[m.old], d.new_info[m.new]
        link = f'<a href="#f{i}">' if i < limit else ""
        out.append(f"<tr><td>{m.similarity:.0%} <span class='bar' style='width:{int(m.similarity * 60)}px'></span>"
                   f"</td><td class='mono'>{link}{esc(m.old_name)}{'</a>' if link else ''} "
                   f"<span class='muted'>{m.old:#x}</span></td><td class='mono'>{esc(m.new_name)} "
                   f"<span class='muted'>{m.new:#x}</span></td><td>{esc(m.stage)}</td>"
                   f"<td>{oi.blocks} &rarr; {ni.blocks}</td><td>{len(oi.insns)} &rarr; {len(ni.insns)}</td></tr>")
    out.append("</table></div>")
    for title, items, info in (("Removed functions", d.removed, d.old_info), ("Added functions", d.added, d.new_info)):
        out.append(f"<h2>{title} ({len(items)})</h2>")
        if items:
            out.append("<div class='scroll'><table><tr><th>Address</th><th>Name</th><th>Size</th><th>Blocks</th></tr>")
            for a in items:
                out.append(f"<tr><td class='mono'>{a:#x}</td><td class='mono'>{esc(info[a].name)}</td>"
                           f"<td>{info[a].size}</td><td>{info[a].blocks}</td></tr>")
            out.append("</table></div>")
    out.append("<h2>Details</h2>")
    for i, m in enumerate(changed[:limit]):
        if progress:
            progress(f"details {i + 1}/{min(len(changed), limit)}: {m.old_name}")
        out.append(f"<h3 id='f{i}'>{esc(m.old_name)} &rarr; {esc(m.new_name)} ({m.similarity:.0%})</h3>")
        out.append("<div class='scroll'><table class='code'>")
        for kind, o, n, oa, na in d.instruction_diff(m):
            out.append(f"<tr class='{kind}'><td class='muted'>{'' if oa is None else f'{oa:x}'}</td>"
                       f"<td>{esc(o or '')}</td><td class='muted'>{'' if na is None else f'{na:x}'}</td>"
                       f"<td>{esc(n or '')}</td></tr>")
        out.append("</table></div>")
        if decompile:
            try:
                lines = d.c_diff(m)
            except Exception as e:
                lines = [f"(the decompiler failed: {e})"]
            if lines:
                body = []
                for line in lines:
                    cls = "a" if line.startswith("+") and not line.startswith("+++") else \
                        "r" if line.startswith("-") and not line.startswith("---") else ""
                    body.append(f"<span class='{cls}'>{esc(line)}</span>")
                out.append("<pre class='cdiff'>" + "".join(body) + "</pre>")
            else:
                out.append("<p class='muted'>The decompiled C is the same (the changes are in registers or order).</p>")
    out.append("</body></html>")
    return "\n".join(out)
