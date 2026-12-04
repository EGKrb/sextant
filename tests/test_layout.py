"""The graph layout: boxes do not overlap, edges end on their target, back edges and loops are routed."""
import os
import random
import time

import pytest

from sextant.gui.layout import layout


def check(sizes, edges, entry):
    pos, routes = layout(sizes, edges, entry)
    assert set(pos) == set(sizes)
    rects = {n: (x, y, x + sizes[n][0], y + sizes[n][1]) for n, (x, y) in pos.items()}
    items = list(rects.values())
    for i, a in enumerate(items):
        for b in items[i + 1:]:
            assert a[2] <= b[0] or b[2] <= a[0] or a[3] <= b[1] or b[3] <= a[1], (a, b)
    for s, d, pts in routes:
        assert len(pts) >= 2
        x, y, r, btm = rects[d]
        ex, ey = pts[-1]
        if s != d:
            assert abs(ey - y) < 1e-6 and x <= ex <= r          # on the target's top
            # orthogonal segments
            for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
                assert abs(x0 - x1) < 1e-6 or abs(y0 - y1) < 1e-6
    return pos, routes


def test_diamond_and_loop():
    sizes = {n: (80, 40) for n in "abcde"}
    edges = [("a", "b"), ("a", "c"), ("b", "d"), ("c", "d"), ("d", "a"), ("d", "e"), ("c", "c"), ("a", "e")]
    pos, routes = check(sizes, edges, "a")
    assert pos["a"][1] < pos["b"][1] < pos["d"][1] < pos["e"][1]
    assert len(routes) == len(edges)


def test_random_graphs():
    rnd = random.Random(7)
    for _ in range(30):
        n = rnd.randint(1, 40)
        sizes = {i: (rnd.randint(40, 300), rnd.randint(20, 200)) for i in range(n)}
        edges = [(rnd.randrange(n), rnd.randrange(n)) for _ in range(rnd.randint(0, 2 * n))]
        check(sizes, edges, 0)


def test_large_graph_is_fast():
    rnd = random.Random(1)
    n = 600
    sizes = {i: (rnd.randint(60, 400), rnd.randint(20, 300)) for i in range(n)}
    edges = [(i, i + 1) for i in range(n - 1)] + [(rnd.randrange(n), rnd.randrange(n)) for _ in range(n)]
    t = time.perf_counter()
    check(sizes, edges, 0)
    assert time.perf_counter() - t < 20
