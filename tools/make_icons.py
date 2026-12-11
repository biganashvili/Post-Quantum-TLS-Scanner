#!/usr/bin/env python3
"""Generate the default (neutral) toolbar icons without third-party libraries."""
import os
import struct
import zlib

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "icons")
COLOR = (37, 99, 235)  # blue: neutral / not yet scanned


def bezier(p0, p1, p2, p3, n=24):
    pts = []
    for i in range(1, n + 1):
        t = i / n
        u = 1 - t
        pts.append(tuple(u**3 * a + 3 * u * u * t * b + 3 * u * t * t * c + t**3 * d
                         for a, b, c, d in zip(p0, p1, p2, p3)))
    return pts


SHIELD = [(0.5, 0.04), (0.9, 0.18), (0.9, 0.48)]
SHIELD += bezier((0.9, 0.48), (0.9, 0.73), (0.72, 0.89), (0.5, 0.97))
SHIELD += bezier((0.5, 0.97), (0.28, 0.89), (0.1, 0.73), (0.1, 0.48))
SHIELD += [(0.1, 0.18)]


def inside(poly, x, y):
    c = False
    j = len(poly) - 1
    for i in range(len(poly)):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            c = not c
        j = i
    return c


def in_glyph(x, y):
    # A white "Q": ring plus tail.
    dx, dy = x - 0.5, y - 0.48
    r = (dx * dx + dy * dy) ** 0.5
    ring = 0.13 <= r <= 0.21
    tail = abs((x - 0.6) - (y - 0.58)) < 0.05 and 0.58 <= x <= 0.72
    return ring or tail


def render(size, ss=4):
    rows = []
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            shield = glyph = 0
            for sy in range(ss):
                for sx in range(ss):
                    x = (px + (sx + 0.5) / ss) / size
                    y = (py + (sy + 0.5) / ss) / size
                    if inside(SHIELD, x, y):
                        shield += 1
                        if in_glyph(x, y):
                            glyph += 1
            n = ss * ss
            a = shield / n
            g = glyph / shield if shield else 0
            rgb = [round(c * (1 - g) + 255 * g) for c in COLOR]
            row += bytes(rgb + [round(a * 255)])
        rows.append(bytes(row))
    return b"".join(rows)


def png(size, raw):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


os.makedirs(ROOT, exist_ok=True)
for s in (16, 32, 48, 128):
    with open(os.path.join(ROOT, f"icon{s}.png"), "wb") as f:
        f.write(png(s, render(s)))
    print(f"icons/icon{s}.png")
