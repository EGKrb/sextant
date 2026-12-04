"""Layered layout of a control-flow graph (the Sugiyama method), with orthogonal edge routes that go around the
boxes: blocks are put in rows by their longest path from the entry, every edge that spans rows gets a slot in
each row it crosses, the rows are ordered to reduce crossings and the slots are placed near their neighbours.

    pos, routes = layout({block: (width, height)}, [(src, dst)], entry)

pos gives each block's top-left corner; routes gives (src, dst, [(x, y), ...]) for every edge, the last point on
the target's border. Back edges leave the source from below and climb on the right; a block's edge to itself
is a small loop on its right side.
"""
from __future__ import annotations

from collections import defaultdict

DUMMY_WIDTH = 14
SELF_LOOP = 18


class _Dummy:
    """an edge's slot in a row it crosses"""
    __slots__ = ("edge", "layer", "anchor")

    def __init__(self, edge, layer, anchor=None):
        self.edge = edge
        self.layer = layer
        self.anchor = anchor        # back edges: the block in the same row the slot stays beside


def layout(sizes: dict, edges: list, entry, hgap: float = 36, vgap: float = 56, sweeps: int = 8):
    nodes = list(sizes)
    if not nodes:
        return {}, []
    edges = list(dict.fromkeys((s, d) for s, d in edges if s in sizes and d in sizes))
    succ = defaultdict(list)
    for s, d in edges:
        if s != d:
            succ[s].append(d)

    # back edges (depth-first search from the entry, then from what it did not reach)
    state, post, back = {}, [], set()

    def dfs(root):
        state[root] = 1
        stack = [(root, iter(succ[root]))]
        while stack:
            n, it = stack[-1]
            for m in it:
                if state.get(m) == 1:
                    back.add((n, m))
                elif m not in state:
                    state[m] = 1
                    stack.append((m, iter(succ[m])))
                    break
            else:
                state[n] = 2
                post.append(n)
                stack.pop()
    dfs(entry if entry in sizes else nodes[0])
    for n in nodes:
        if n not in state:
            dfs(n)
    topo = post[::-1]
    rank = {n: i for i, n in enumerate(topo)}

    # rows: the longest path over forward edges
    layer = {n: 0 for n in nodes}
    for n in topo:
        for m in succ[n]:
            if (n, m) not in back:
                layer[m] = max(layer[m], layer[n] + 1)
    nlayers = max(layer.values()) + 1

    # the slots of the edges that cross rows
    rows: list[list] = [[] for _ in range(nlayers)]
    for n in sorted(nodes, key=rank.get):
        rows[layer[n]].append(n)
    up, down = defaultdict(list), defaultdict(list)     # neighbours in the row above / below
    chains = {}                                          # edge -> the slots it goes through, in order
    width = {n: sizes[n][0] + (SELF_LOOP if (n, n) in edges else 0) for n in nodes}

    def link(a, b):
        down[a].append(b)
        up[b].append(a)

    for e in edges:
        s, d = e
        if s == d:
            continue
        if e not in back:
            chain = [_Dummy(e, k) for k in range(layer[s] + 1, layer[d])]
            seq = [s] + chain + [d]
            for a, b in zip(seq, seq[1:]):
                link(a, b)
        else:
            # from the source's row up to the target's row, beside both
            chain = [_Dummy(e, k) for k in range(layer[s], layer[d] - 1, -1)]
            chain[0].anchor = s
            chain[-1].anchor = d
            for a, b in zip(chain[::-1], chain[::-1][1:]):      # upper slot first
                link(a, b)
        chains[e] = chain
        for x in chain:
            rows[x.layer].append(x)
            width[x] = DUMMY_WIDTH

    # order each row by the mean position of its neighbours (sweeps down and up)
    def positions():
        return {n: i for row in rows for i, n in enumerate(row)}
    order = positions()
    for it in range(sweeps):
        downward = it % 2 == 0
        for k in (range(1, nlayers) if downward else range(nlayers - 2, -1, -1)):
            key = {}
            for n in rows[k]:
                if isinstance(n, _Dummy) and n.anchor is not None:
                    key[n] = order[n.anchor] + 0.5
                    continue
                nb = up[n] if downward else down[n]
                key[n] = sum(order[m] for m in nb) / len(nb) if nb else order[n]
            rows[k].sort(key=lambda n: key[n])
            for i, n in enumerate(rows[k]):
                order[n] = i

    # x: centres near the neighbours' centres, keeping each row's order and gaps
    cx = {}
    for row in rows:
        x = 0.0
        for n in row:
            cx[n] = x + width[n] / 2
            x += width[n] + hgap

    def gap(a, b):
        return width[a] / 2 + hgap + width[b] / 2

    def place(row, want):
        if not row:
            return
        left = [want[row[0]]]
        for a, b in zip(row, row[1:]):
            left.append(max(want[b], left[-1] + gap(a, b)))
        right = [want[row[-1]]]
        for a, b in zip(row[::-1], row[::-1][1:]):
            right.append(min(want[b], right[-1] - gap(b, a)))
        right.reverse()
        mid = [(l + r) / 2 for l, r in zip(left, right)]
        for i in range(1, len(row)):
            mid[i] = max(mid[i], mid[i - 1] + gap(row[i - 1], row[i]))
        for n, x in zip(row, mid):
            cx[n] = x

    for it in range(2 * sweeps):
        downward = it % 2 == 0
        for k in (range(nlayers) if downward else range(nlayers - 1, -1, -1)):
            want = {}
            for n in rows[k]:
                if isinstance(n, _Dummy) and n.anchor is not None:
                    want[n] = cx[n.anchor] + width[n.anchor] / 2 + hgap / 2
                    continue
                nb = up[n] + down[n] if it >= sweeps else (up[n] if downward else down[n])
                want[n] = sum(cx[m] for m in nb) / len(nb) if nb else cx[n]
            place(rows[k], want)
    shift = -cx[entry if entry in cx else nodes[0]]
    for n in cx:
        cx[n] += shift

    # y: rows one under the other
    top, bottom = [], []
    y = 0.0
    for k in range(nlayers):
        h = max((sizes[n][1] for n in rows[k] if not isinstance(n, _Dummy)), default=0)
        top.append(y)
        bottom.append(y + h)
        y += h + vgap
    pos = {n: (cx[n] - sizes[n][0] / 2 - (SELF_LOOP / 2 if (n, n) in edges else 0), top[layer[n]]) for n in nodes}

    def gap_y(k, i):
        """the height of the horizontal part under row k (k = -1: above the first row), spread per edge"""
        base = bottom[k] + vgap / 2 if k >= 0 else -vgap / 2
        return base + ((i % 5) - 2) * (vgap / 12)

    # routes: first the column each edge leaves and reaches, to spread the ports along the boxes
    first, last = {}, {}
    for e, chain in chains.items():
        s, d = e
        first[e] = cx[chain[0]] if chain else cx[d]
        last[e] = cx[chain[-1]] if chain else cx[s]
    out_port, in_port = {}, {}
    outs, ins = defaultdict(list), defaultdict(list)
    for e in chains:
        outs[e[0]].append(e)
        ins[e[1]].append(e)
    for n, es in outs.items():
        es.sort(key=lambda e: first[e])
        w = sizes[n][0]
        for i, e in enumerate(es):
            out_port[e] = pos[n][0] + w * (i + 1) / (len(es) + 1)
    for n, es in ins.items():
        es.sort(key=lambda e: last[e])
        w = sizes[n][0]
        for i, e in enumerate(es):
            in_port[e] = pos[n][0] + w * (i + 1) / (len(es) + 1)

    routes = []
    for i, (e, chain) in enumerate(chains.items()):
        s, d = e
        sx, sy = out_port[e], pos[s][1] + sizes[s][1]
        tx, ty = in_port[e], pos[d][1]
        pts = [(sx, sy)]
        if e not in back:
            k = layer[s]
            for x in chain:             # down through each row it crosses
                pts += [(pts[-1][0], gap_y(k, i)), (cx[x], gap_y(k, i))]
                k += 1
            pts += [(pts[-1][0], gap_y(k, i)), (tx, gap_y(k, i)), (tx, ty)]
        else:
            k = layer[s]
            for x in chain:             # under the source, then up beside each row
                pts += [(pts[-1][0], gap_y(k, i)), (cx[x], gap_y(k, i))]
                k -= 1
            pts += [(pts[-1][0], gap_y(k, i)), (tx, gap_y(k, i)), (tx, ty)]
        routes.append((s, d, _simplify(pts)))
    for n in nodes:
        if (n, n) in edges:
            x, y = pos[n]
            w, h = sizes[n]
            r = x + w
            routes.append((n, n, [(r, y + h * 0.7), (r + SELF_LOOP - 4, y + h * 0.7),
                                  (r + SELF_LOOP - 4, y + h * 0.3), (r, y + h * 0.3)]))
    return pos, routes


def _simplify(pts):
    """without repeated points and points in the middle of a straight run"""
    out = []
    for p in pts:
        if out and abs(out[-1][0] - p[0]) < 1e-9 and abs(out[-1][1] - p[1]) < 1e-9:
            continue
        if len(out) >= 2:
            (x0, y0), (x1, y1) = out[-2], out[-1]
            if (abs(x0 - x1) < 1e-9 and abs(x1 - p[0]) < 1e-9) or (abs(y0 - y1) < 1e-9 and abs(y1 - p[1]) < 1e-9):
                out[-1] = p
                continue
        out.append(p)
    return out
