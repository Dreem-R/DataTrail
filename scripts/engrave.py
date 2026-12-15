"""Draw the DataTrail artwork: a detective and a foggy skyline, as a tinted engraving.

    pip install numpy pillow
    python scripts/engrave.py            # writes src/datatrail/audit/static/art/*.webp

The pictures are original. Every form is a smooth outline with a tone (how dark it is at each
point); the tone is then cut into ink lines that swell and thin, the way a steel engraver
shades, over a flat wash of colour.
"""

# Long lines are outlines: one shape per line is easier to adjust against the picture.
# ruff: noqa: E501, E731

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

OUT = Path(__file__).resolve().parents[1] / "src" / "datatrail" / "audit" / "static" / "art"

WHITE, BLACK, OUTER = "#eeefea", "#2f2f30", "#565d64"
LEISURE, BLISS = "#6a8ba5", "#b2c8d8"
OAK, STURDY = "#bb8d6b", "#69482b"
SKIN = "#ead3bd"


def rgb(c: str) -> np.ndarray:
    return np.array([int(c[i : i + 2], 16) for i in (1, 3, 5)], float) / 255


def curve(points, closed=True, n=14) -> list[tuple[float, float]]:
    """A smooth line through the points. A point written (x, y, 1) is a sharp corner."""
    pts = [np.array(p[:2], float) for p in points]
    sharp = [len(p) > 2 for p in points]
    size = len(pts)
    out = []
    for i in range(size if closed else size - 1):
        a, b = pts[i], pts[(i + 1) % size]
        before = pts[i - 1] if (closed or i) and not sharp[i] else a
        j = (i + 1) % size
        after = pts[(i + 2) % size] if (closed or i + 2 < size) and not sharp[j] else b
        for t in np.linspace(0, 1, n, endpoint=False):
            out.append(tuple(0.5 * (
                2 * a + (b - before) * t + (2 * before - 5 * a + 4 * b - after) * t**2
                + (3 * a - before - 3 * b + after) * t**3
            )))  # fmt: skip
    if not closed:
        out.append(tuple(pts[-1]))
    return out


def smooth(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


class Plate:
    """One transparent picture, w by h units, drawn at `scale` pixels a unit."""

    def __init__(self, w, h, scale, pitch=6.0, seed=7, wobble=1.6):
        self.k, self.pitch, self.wobble = scale, pitch, wobble
        self.size = (int(w * scale), int(h * scale))
        self.y, self.x = np.mgrid[0 : self.size[1], 0 : self.size[0]] / scale
        self.color = np.zeros((*self.x.shape, 3))
        self.alpha = np.zeros(self.x.shape)
        rng = np.random.default_rng(seed)
        small = Image.fromarray(
            (rng.random((int(h / 45) + 2, int(w / 45) + 2)) * 255).astype("uint8")
        )
        self.noise = np.asarray(small.resize(self.size, Image.BICUBIC), float) / 255 - 0.5

    def box(self, pts, pad):
        """The pixels these points can touch, so small things are quick to draw."""
        xs, ys = [q[0] for q in pts], [q[1] for q in pts]
        x0, y0 = int((min(xs) - pad) * self.k), int((min(ys) - pad) * self.k)
        x1, y1 = int((max(xs) + pad) * self.k) + 2, int((max(ys) + pad) * self.k) + 2
        w, h = self.size
        x0, x1 = sorted((min(max(x0, 0), w - 1), min(max(x1, 1), w)))
        y0, y1 = sorted((min(max(y0, 0), h - 1), min(max(y1, 1), h)))
        return slice(y0, y1), slice(x0, x1)

    def canvas(self, box):
        rows, cols = box
        size = (cols.stop - cols.start, rows.stop - rows.start)
        im = Image.new("L", (size[0] * 2, size[1] * 2))
        f = self.k * 2
        at = lambda q: (q[0] * f - cols.start * 2, q[1] * f - rows.start * 2)  # noqa: E731
        return im, ImageDraw.Draw(im), at, size

    def mask(self, pts, box) -> np.ndarray:
        im, d, at, size = self.canvas(box)
        d.polygon([at(q) for q in pts], fill=255)
        return np.asarray(im.resize(size, Image.BOX), float) / 255

    def stroke(self, pts, width, box, taper=True) -> np.ndarray:
        im, d, at, size = self.canvas(box)
        f = self.k * 2
        n = max(len(pts) - 1, 1)
        for i, (a, b) in enumerate(zip(pts, pts[1:], strict=False)):
            w = (
                width * (0.25 + 0.75 * np.sin(np.pi * min(max((i + 0.5) / n, 0), 1)))
                if taper
                else width
            )
            (ax, ay), (bx, by) = at(a), at(b)
            d.line([(ax, ay), (bx, by)], fill=255, width=max(1, int(w * f)))
            r = w * f / 2
            d.ellipse([bx - r, by - r, bx + r, by + r], fill=255)
        return np.asarray(im.resize(size, Image.BOX), float) / 255

    def blur(self, m, r) -> np.ndarray:
        im = Image.fromarray((np.clip(m, 0, 1) * 255).astype("uint8"))
        return np.asarray(im.filter(ImageFilter.GaussianBlur(r * self.k)), float) / 255

    def lay(self, color, m, box):
        """Put paint on top of what is there."""
        c = rgb(color) if isinstance(color, str) else color
        under, alpha = self.color[box], self.alpha[box]
        a = m + alpha * (1 - m)
        with np.errstate(invalid="ignore", divide="ignore"):
            mixed = (c * m[..., None] + under * (alpha * (1 - m))[..., None]) / a[..., None]
        self.color[box] = np.where(a[..., None] > 0, mixed, under)
        self.alpha[box] = a

    def form(self, pts, wash, tone, angle=20, bend=0.0, center=None, folds=(), ink=BLACK,
             edge=2.4, shade=0.35, pitch=None, rim=0.0, pattern=None, cross=0.58):  # fmt: skip
        """One solid thing. `tone` is 0 (paper) to 1 (black), a number or f(x, y)."""
        box = self.box(pts, edge + 4)
        m, x, y, noise = self.mask(pts, box), self.x[box], self.y[box], self.noise[box]
        t = tone(x, y) if callable(tone) else np.full(x.shape, float(tone))
        for line, width, amount in folds:
            t = t + amount * self.blur(self.stroke(line, width, box), width * 0.55)
        if rim:  # turn away from the light near the outline
            t = t + rim * (1 - np.clip(self.blur(m, 16) * 2 - 1, 0, 1)) * 0.8
        t = np.clip(t + noise * 0.12, 0, 1)
        base = rgb(wash) * (1 - shade * t[..., None])
        if pattern is not None:
            base = pattern(x, y, base, t)
        self.lay(base, m, box)
        p = pitch or self.pitch
        cx, cy = center or (0, 0)

        def lines(deg, level):
            a = np.radians(deg)
            u = x * np.cos(a) + y * np.sin(a)
            v = -x * np.sin(a) + y * np.cos(a)
            v0 = -cx * np.sin(a) + cy * np.cos(a)
            phase = (u + bend * (v - v0) ** 2 + noise * p * self.wobble) / p
            ridge = np.abs(2 * (phase % 1) - 1)
            return smooth((level - ridge) / (2.2 / (p * self.k)) + 0.5) * (level > 0.03)

        inked = np.maximum(lines(angle + 90, t * 0.96), lines(angle + 150, (t - cross) * 1.5))
        self.lay(ink, m * inked * 0.94, box)
        if edge:
            self.lay(ink, self.stroke([*pts, pts[0]], edge, box, taper=False) * 0.95, box)

    def line(self, points, width=2.2, ink=BLACK, closed=False, taper=True, amount=0.95):
        pts = curve(points, closed)
        box = self.box(pts, width + 2)
        self.lay(ink, self.stroke(pts, width, box, taper) * amount, box)

    def save(self, name, shrink=1.0):
        rgba = np.dstack([np.clip(self.color, 0, 1), np.clip(self.alpha, 0, 1)])
        im = Image.fromarray((rgba * 255).astype("uint8"))
        if shrink != 1:
            im = im.resize((int(im.width * shrink), int(im.height * shrink)), Image.LANCZOS)
        OUT.mkdir(parents=True, exist_ok=True)
        im.save(OUT / name, quality=82, method=6)
        print(name, im.size, f"{(OUT / name).stat().st_size // 1024} KB")


def tweed(x, y, base, t, angle=0.0, size=46):
    """A country check: pale and dark threads over the wash."""
    a = np.radians(angle)
    u, v = x * np.cos(a) + y * np.sin(a), -x * np.sin(a) + y * np.cos(a)
    out = base.copy()
    for w, at, width, color, amount in (
        (u, 0.0, 0.07, STURDY, 0.62), (v, 0.0, 0.07, STURDY, 0.62),
        (u, 0.16, 0.04, STURDY, 0.4), (v, 0.16, 0.04, STURDY, 0.4),
        (u, 0.55, 0.045, "#f0dcc0", 0.6), (v, 0.55, 0.045, "#f0dcc0", 0.6),
    ):  # fmt: skip
        d = np.abs(((w / size - at + 0.5) % 1) - 0.5)
        hit = smooth((width - d) * 30 + 0.5) * amount * (1 - 0.5 * t)
        out = out * (1 - hit[..., None]) + rgb(color) * hit[..., None]
    return out


def detective():
    p = Plate(1000, 1120, 1.7, pitch=6.2)

    def light(cx, cy, reach, low=0.1, high=0.85):
        """Lit from the upper left: darker the further right and down."""
        return lambda x, y: low + (high - low) * smooth(((x - cx) * 0.86 + (y - cy) * 0.5) / reach)

    # ---- the back of the cape, behind everything
    p.form(curve([(600, 560, 1), (735, 600), (850, 700), (925, 860), (965, 1010), (985, 1125, 1),
                  (520, 1125, 1), (540, 800)]),
           OAK, light(560, 560, 620, 0.22, 0.88), angle=62, bend=0.0009, center=(760, 860),
           folds=[(curve([(720, 640), (800, 820), (832, 1120)], False), 26, 0.5),
                  (curve([(800, 690), (885, 880), (915, 1120)], False), 20, 0.45),
                  (curve([(655, 650), (705, 860), (720, 1120)], False), 24, 0.45)],
           pattern=lambda x, y, b, t: tweed(x, y, b, t, 14), edge=3)  # fmt: skip

    # ---- dark suit and waistcoat seen between the cape edges
    p.form(curve([(436, 560, 1), (400, 660), (372, 800), (360, 960), (352, 1125, 1), (640, 1125, 1),
                  (640, 600, 1)]),
           OUTER, light(340, 560, 420, 0.62, 1.0), angle=78, bend=0.0006, center=(450, 850),
           shade=0.55)  # fmt: skip
    for y in (800, 872, 944, 1016, 1088):
        p.form(curve([(398, y - 9), (407, y), (398, y + 9), (389, y)]), OAK, 0.15, edge=1.6)
    p.line([(452, 700), (425, 800), (412, 1120)], 3.4, "#8d979f")

    # ---- neck, shirt collar, cravat
    p.form(curve([(448, 500, 1), (452, 590), (470, 640, 1), (620, 620, 1), (618, 440, 1)]), SKIN,
           light(430, 470, 150, 0.35, 0.95), angle=8, bend=0.002, center=(530, 560))  # fmt: skip
    p.form(curve([(436, 552, 1), (462, 568), (540, 570), (622, 540, 1), (632, 610, 1), (540, 640),
                  (455, 634), (424, 600, 1)]),
           WHITE, light(440, 540, 330, 0.02, 0.6), angle=84, edge=2.6)  # fmt: skip
    p.form(curve([(430, 606, 1), (470, 628), (505, 640, 1), (480, 720), (440, 790, 1), (412, 720),
                  (404, 650)]),
           LEISURE, light(400, 600, 150, 0.2, 0.9), angle=35, bend=0.002, center=(450, 690),
           folds=[(curve([(452, 630), (450, 700), (438, 770)], False), 10, 0.5)])  # fmt: skip

    # ---- the face, in profile, looking left
    face = curve([
        (420, 262, 1), (408, 292), (398, 314), (404, 330), (386, 352), (362, 384), (346, 406),
        (344, 417), (356, 424), (378, 424, 1), (374, 438), (364, 450), (366, 457), (380, 461, 1),
        (368, 468), (368, 479), (381, 488), (380, 502), (373, 520), (379, 541), (402, 556),
        (440, 552), (500, 530), (560, 496), (600, 440), (606, 360), (590, 270, 1),
    ])  # fmt: skip
    p.form(
        face,
        SKIN,
        light(392, 320, 260, 0.02, 0.86),
        angle=28,
        bend=0.0016,
        center=(500, 420),
        shade=0.28,
        pitch=5.2,
        edge=2.8,
        folds=[
            (curve([(470, 400), (455, 450), (430, 500)], False), 34, 0.42),  # hollow cheek
            (curve([(404, 332), (425, 338), (452, 336)], False), 13, 0.55),  # eye socket
            (curve([(384, 420), (398, 430), (404, 452)], False), 8, 0.35),  # beside the mouth
            (curve([(400, 552), (470, 538), (560, 492)], False), 22, 0.5),  # under the jaw
            (curve([(372, 404), (386, 408), (392, 420)], False), 7, 0.5),
        ],
    )  # nostril wing
    # brow, eye, nostril, mouth
    p.line([(396, 312), (414, 306), (440, 309), (462, 320)], 8.5)
    p.form(curve([(408, 338, 1), (420, 331), (438, 339, 1), (422, 345)]), WHITE, 0.05, edge=1.8)
    p.form(curve([(413, 337), (418, 332), (424, 337), (418, 343)]), BLACK, 1.0, edge=0)
    p.line([(404, 338), (419, 329), (444, 340)], 4)
    p.line([(446, 332), (456, 340), (460, 350)], 1.8)
    p.line([(362, 417), (371, 412), (377, 419)], 4)
    p.line([(379, 461), (396, 458), (412, 464)], 3.6)
    p.line([(384, 424), (400, 440), (408, 462)], 2)
    p.line([(440, 400), (452, 432), (446, 470)], 1.8)
    # ear and sideburn
    p.form(curve([(540, 290, 1), (520, 340), (508, 402), (516, 456), (534, 470), (544, 420),
                  (560, 360), (610, 300, 1)]),
           STURDY, light(490, 300, 130, 0.5, 1.0), angle=70, edge=1.5)  # fmt: skip
    p.form(curve([(552, 366), (574, 346), (596, 360), (596, 398), (578, 432), (562, 440),
                  (554, 412)]),
           SKIN, light(545, 340, 90, 0.2, 0.8), angle=30, pitch=5, edge=2.6)  # fmt: skip
    p.line([(566, 372), (582, 364), (586, 386), (570, 412)], 2.6)
    p.form(curve([(594, 300, 1), (600, 380), (592, 450), (622, 500), (648, 440), (650, 330, 1)]),
           STURDY, light(560, 300, 110, 0.6, 1.0), angle=74, edge=1.8)  # fmt: skip

    # ---- deerstalker
    p.form(curve([(640, 296, 1), (706, 312), (762, 350), (774, 372, 1), (716, 366), (640, 338, 1)]),
           OAK, light(600, 290, 190, 0.45, 1.0), angle=20, pattern=lambda x, y, b, t: tweed(x, y, b, t, 24, 36),
           edge=3)  # fmt: skip
    crown = curve([(404, 262, 1), (410, 210), (452, 160), (520, 128), (590, 130), (652, 172),
                   (684, 238), (680, 318, 1), (600, 326), (500, 300), (440, 278)])  # fmt: skip
    p.form(crown, OAK, light(420, 150, 330, 0.04, 0.95), angle=42, bend=0.0017, center=(540, 250),
           pattern=lambda x, y, b, t: tweed(x, y, b, t, -8 + 0.0, 38), edge=3.2, folds=[
               (curve([(556, 130), (510, 190), (492, 296)], False), 9, 0.5),
               (curve([(566, 132), (630, 200), (646, 316)], False), 10, 0.5)])  # fmt: skip
    p.line([(556, 130), (510, 190), (492, 296)], 2.8)
    p.line([(566, 132), (626, 200), (640, 318)], 2.8)
    # ear flap, tied up on top with a ribbon
    p.form(curve([(470, 150), (520, 112), (560, 106), (612, 116), (650, 160), (640, 214), (584, 250),
                  (520, 236), (478, 196)]),
           OAK, light(470, 110, 230, 0.08, 0.9), angle=30, bend=0.002, center=(560, 180),
           pattern=lambda x, y, b, t: tweed(x, y, b, t, 30, 38), edge=3)  # fmt: skip
    p.form(
        curve([(556, 112), (520, 80), (498, 92), (506, 116), (552, 120)]),
        BLACK,
        0.7,
        edge=2,
        shade=0,
    )
    p.form(
        curve([(560, 112), (600, 74), (626, 86), (616, 114), (566, 122)]),
        BLACK,
        0.8,
        edge=2,
        shade=0,
    )
    p.form(curve([(548, 104), (566, 102), (572, 118), (556, 124)]), OUTER, 0.6, edge=2)
    # front peak
    p.form(curve([(446, 262, 1), (400, 262), (352, 282), (318, 314, 1), (366, 312), (420, 306),
                  (470, 296, 1)]),
           OAK, light(330, 262, 150, 0.1, 0.9), angle=12, bend=0.002, center=(390, 290),
           pattern=lambda x, y, b, t: tweed(x, y, b, t, -22, 34), edge=3.2)  # fmt: skip
    p.line([(404, 266), (470, 286), (560, 312), (680, 322)], 5)

    # ---- upright coat collar
    p.form(curve([(640, 470, 1), (672, 520), (690, 610), (640, 680), (560, 740, 1), (520, 690),
                  (556, 620), (620, 560)]),
           OAK, light(540, 500, 240, 0.2, 0.95), angle=58, bend=0.001, center=(610, 600),
           pattern=lambda x, y, b, t: tweed(x, y, b, t, 34, 42), edge=3)  # fmt: skip

    # ---- sleeve of the raised arm, then the cape falling over it
    sleeve = curve([(240, 682, 1), (226, 760), (228, 850), (252, 940), (300, 1020), (420, 1040),
                    (450, 900), (392, 846), (350, 780), (330, 686, 1)])  # fmt: skip
    p.form(sleeve, OAK, light(205, 690, 270, 0.06, 0.95), angle=-32, bend=0.0016, center=(290, 830),
           pattern=lambda x, y, b, t: tweed(x, y, b, t, 52, 42), edge=3.2, folds=[
               (curve([(336, 790), (290, 818), (240, 826)], False), 12, 0.5),
               (curve([(352, 830), (306, 872), (250, 890)], False), 14, 0.45),
               (curve([(384, 880), (340, 940), (300, 990)], False), 18, 0.5)])  # fmt: skip
    cape = curve([(566, 700, 1), (524, 738), (462, 790), (404, 850), (362, 924), (336, 1010),
                  (322, 1125, 1), (860, 1125, 1), (846, 960), (800, 800), (730, 670),
                  (672, 600, 1)])  # fmt: skip
    p.form(cape, OAK, light(360, 700, 640, 0.03, 0.84), angle=48, bend=0.0011, center=(590, 930),
           pattern=lambda x, y, b, t: tweed(x, y, b, t, 10, 50), edge=3.4, folds=[
               (curve([(560, 760), (470, 880), (440, 1120)], False), 24, 0.5),
               (curve([(610, 740), (560, 900), (548, 1120)], False), 20, 0.42),
               (curve([(660, 720), (668, 900), (660, 1120)], False), 22, 0.48),
               (curve([(720, 740), (770, 920), (780, 1120)], False), 20, 0.5),
               (curve([(500, 780), (412, 900), (380, 1120)], False), 18, 0.4)])  # fmt: skip
    for pts in ([(560, 760), (470, 880), (440, 1120)], [(610, 750), (562, 900), (550, 1120)], [(660, 720), (668, 900), (660, 1120)],
                [(720, 740), (770, 920), (780, 1120)]):  # fmt: skip
        p.line(pts, 3)
    p.form(curve([(566, 712), (578, 722), (570, 738), (554, 732)]), STURDY, 0.6, edge=2)

    # ---- cuff and palm. The page lays the magnifier's handle on the palm, and the fingers
    # are a second picture on top, so the hand really closes around it.
    p.form(curve([(238, 672, 1), (258, 650), (318, 656), (334, 680, 1), (324, 712), (272, 712),
                  (236, 698)]),
           WHITE, light(240, 640, 110, 0.02, 0.6), angle=75, pitch=5, edge=2.6)  # fmt: skip

    def at(s, t, *corner):
        """A point of the hand: s across the handle (right is plus), t down along it."""
        return (262 + 0.927 * s + 0.375 * t, 590 - 0.375 * s + 0.927 * t, *corner)

    p.form(curve([at(-34, -44), at(-8, -56), at(30, -50), at(52, -22), at(58, 16), at(46, 60),
                  (318, 664), (262, 660), at(-30, 54), at(-44, 10)]),
           OUTER, light(225, 540, 130, 0.3, 0.9), angle=20, bend=0.003, center=(266, 600), pitch=5.2,
           shade=0.45, edge=3)  # fmt: skip
    p.save("detective.webp", 0.82)

    p = Plate(1000, 1120, 1.7, pitch=5)
    # little finger first, so each finger overlaps the one below it
    for t, tip, knuckle, r in (
        (47, 16, -40, 11.5),
        (24, 25, -47, 13),
        (-1, 30, -50, 14),
        (-27, 27, -47, 13.5),
    ):
        lean = 5  # fingertips sit a little lower than the knuckles
        x, y = at(knuckle, t)[:2]
        p.form(curve([at(knuckle + 3, t - r * 0.75), at(knuckle + 18, t - r), at(0, t - r + lean * 0.5),
                      at(tip - 8, t - r + lean), at(tip + 3, t + lean), at(tip - 8, t + r + lean),
                      at(0, t + r + lean * 0.5), at(knuckle + 16, t + r), at(knuckle, t + r * 0.6),
                      at(knuckle - 5, t)]),
               OUTER, light(x - 4, y - 16, 78, 0.06, 0.78), angle=62, bend=0.004, center=at(-10, t)[:2],
               shade=0.4, edge=2.8, rim=0.35)  # fmt: skip
        p.line(
            [at(knuckle + 15, t - r * 0.5), at(knuckle + 18, t + 1), at(knuckle + 15, t + r * 0.6)],
            1.8,
        )
        p.line(
            [
                at(tip - 24, t - r * 0.5 + lean),
                at(tip - 21, t + lean),
                at(tip - 24, t + r * 0.5 + lean),
            ],
            1.6,
        )
    # thumb, from the heel of the hand up and across the handle
    p.form(curve([at(60, 22), at(44, 12), at(34, -14), at(22, -34), at(-6, -44), at(-20, -52), at(-18, -64),
                  at(-2, -69), at(24, -64), at(44, -48), at(57, -20)]),
           OUTER, light(232, 520, 120, 0.05, 0.8), angle=50, bend=0.003, center=at(30, -30)[:2],
           shade=0.4, edge=2.8, rim=0.3)  # fmt: skip
    p.line([at(18, -60), at(22, -50), at(18, -41)], 1.8)
    p.line([at(48, -36), at(42, -24), at(38, -20)], 1.8)
    p.save("grip.webp", 0.82)


def skyline():
    w, h = 2000, 760
    p = Plate(w, h, 1.2, pitch=4.6, seed=3, wobble=0.22)
    rng = np.random.default_rng(23)

    def sink(top, bottom, dark, pale=0.04):
        """Buildings dissolve into fog towards the ground."""
        return lambda x, y: pale + (dark - pale) * (1 - smooth((y - top) / (bottom - top)))

    def fog(top, bottom, amount, color="#dbe5ea"):
        m = amount * smooth((p.y - top) / (bottom - top)) * (p.alpha > 0)
        p.lay(color, m, (slice(0, p.size[1]), slice(0, p.size[0])))

    def pots(x, roof, ink, wash, dark, size=1.0):
        """A brick stack with two or three clay pots."""
        n = rng.integers(2, 4)
        wide = n * 9 * size + 6
        p.form([(x, roof + 26 * size), (x, roof - 22 * size), (x + wide, roof - 22 * size),
                (x + wide, roof + 26 * size)], wash, dark, angle=0, ink=ink, edge=1.2)  # fmt: skip
        p.line([(x - 2, roof - 22 * size), (x + wide + 2, roof - 22 * size)], 3, ink, taper=False)
        for i in range(n):
            q = x + 5 * size + i * 9 * size
            p.form([(q, roof - 23 * size), (q + 1, roof - 36 * size), (q + 5 * size, roof - 36 * size),
                    (q + 6 * size, roof - 23 * size)], wash, dark, angle=90, ink=ink, edge=1.1)  # fmt: skip

    def row(low, high, width, wash, ink, dark, bottom, size):
        x = -30.0
        while x < w:
            bw, top = rng.uniform(*width), rng.uniform(low, high)
            kind = rng.choice(["gable", "slope", "slope", "terrace", "terrace", "mansard"])
            rise = {"gable": bw * 0.62, "slope": 40, "terrace": 10, "mansard": 46}[kind] * size
            rise = min(rise, 74 * size)
            if kind == "gable":
                roof = [(x, top), (x + bw / 2, top - rise), (x + bw, top)]
            elif kind == "mansard":
                roof = [
                    (x, top),
                    (x + bw * 0.1, top - rise),
                    (x + bw * 0.9, top - rise),
                    (x + bw, top),
                ]
            elif kind == "slope":
                roof = [(x, top), (x + bw * 0.04, top - rise * 0.2), (x + bw * 0.3, top - rise),
                        (x + bw * 0.97, top - rise * 0.25), (x + bw, top)]  # fmt: skip
            else:
                roof = [(x, top), (x, top - rise), (x + bw, top - rise), (x + bw, top)]
            at = top - rise * (0.55 if kind in ("gable", "slope") else 1)
            for cx in [x + bw * 0.1] if bw < 90 * size else [x + bw * 0.08, x + bw * 0.74]:
                pots(cx, at, ink, wash, min(1, dark * 1.1), size)
            p.form([*roof], wash, min(1, dark * 1.15), angle=0 if kind != "gable" else 90, ink=ink,
                   edge=1.5, shade=0.3)  # fmt: skip
            p.form([(x, top), (x + bw, top), (x + bw, h + 6), (x, h + 6)], wash, sink(top, bottom, dark),
                   angle=0, ink=ink, edge=0, shade=0.25)  # fmt: skip
            p.line([(x, top), (x + bw, top)], 2.6, ink, taper=False, amount=0.8)
            p.line([(x, top), (x, top + 150 * size)], 1.8, ink, amount=0.7)
            n = max(2, int(bw / (24 * size)))
            for i in range(n):
                wx = x + bw * (i + 0.5) / n
                for k in range(3):
                    wy = top + (18 + 34 * k) * size
                    lit = rng.random() < 0.13
                    p.form([(wx - 4.6 * size, wy), (wx + 4.6 * size, wy), (wx + 4.6 * size, wy + 17 * size),
                            (wx - 4.6 * size, wy + 17 * size)],
                           "#f1dcb6" if lit else wash, 0 if lit else 0.95 - 0.22 * k, angle=90, ink=ink,
                           edge=1.0)  # fmt: skip
            x += bw

    def spire(cx, base, tall, wide, wash, ink, dark):
        tone = lambda x, y: dark * (0.35 + 0.9 * smooth((x - cx + wide) / (2 * wide)))  # noqa: E731
        p.form([(cx - wide, h), (cx - wide, base), (cx + wide, base), (cx + wide, h)], wash, tone,
               angle=0, ink=ink, edge=1.5)  # fmt: skip
        p.form([(cx - wide * 1.12, base), (cx, base - tall), (cx + wide * 1.12, base)], wash, tone,
               angle=0, ink=ink, edge=1.5)  # fmt: skip
        for k in (-1, 1):
            p.form([(cx + k * wide - 4, base), (cx + k * wide, base - 34), (cx + k * wide + 4, base)],
                   wash, dark, ink=ink, edge=1.2)  # fmt: skip
        p.form(curve([(cx - 6, base + 44, 1), (cx - 6, base + 22), (cx, base + 12), (cx + 6, base + 22),
                      (cx + 6, base + 44, 1)]), wash, 0.95, angle=90, ink=ink, edge=1.2)  # fmt: skip

    # ---- far away: the cathedral dome and church spires, almost fog themselves
    far, pale = "#7e9cb3", "#c3d3de"
    spire(250, 420, 70, 13, pale, far, 0.45)
    spire(590, 408, 84, 15, pale, far, 0.45)
    spire(1880, 300, 130, 22, pale, far, 0.5)
    cx, side = 1480, lambda x, y: 0.06 + 0.7 * smooth((x - 1400) / 200)
    p.form(
        [(cx - 150, h), (cx - 150, 400), (cx + 150, 400), (cx + 150, h)],
        pale,
        side,
        angle=0,
        ink=far,
        edge=1.5,
    )
    p.form(
        [(cx - 92, 400), (cx - 92, 318), (cx + 92, 318), (cx + 92, 400)],
        pale,
        side,
        angle=0,
        ink=far,
        edge=1.5,
    )
    for k in range(-5, 6):
        p.line([(cx + k * 16.5, 322), (cx + k * 16.5, 396)], 4.4, far, taper=False, amount=0.75)
    p.form(
        [(cx - 99, 320), (cx - 99, 308), (cx + 99, 308), (cx + 99, 320)],
        pale,
        0.2,
        ink=far,
        edge=1.5,
    )
    p.form(curve([(cx - 84, 308, 1), (cx - 80, 254), (cx - 50, 200), (cx, 178), (cx + 50, 200),
                  (cx + 80, 254), (cx + 84, 308, 1)]), pale, side, angle=90, bend=0, ink=far, edge=1.7)  # fmt: skip
    for k in (-0.75, -0.42, 0, 0.42, 0.75):
        p.line([(cx + 84 * k, 306), (cx + 76 * k, 240), (cx + 16 * k, 182)], 1.6, far, taper=False)
    p.form(
        [(cx - 13, 182), (cx - 13, 142), (cx + 13, 142), (cx + 13, 182)],
        pale,
        0.5,
        angle=90,
        ink=far,
        edge=1.4,
    )
    p.form(
        curve([(cx - 14, 142, 1), (cx - 8, 126), (cx, 118), (cx + 8, 126), (cx + 14, 142, 1)]),
        pale,
        0.6,
        ink=far,
        edge=1.4,
    )
    p.line([(cx, 118), (cx, 84)], 3, far, taper=False)
    p.line([(cx - 8, 96), (cx + 8, 96)], 3, far, taper=False)
    fog(300, 520, 0.75)
    row(430, 480, (44, 84), "#b9ccd9", "#7593aa", 0.45, 620, 0.66)
    fog(430, 600, 0.7)

    # ---- the clock tower, standing in the middle distance
    cx, ink = 1075, "#4b5a68"
    stone = lambda x, y: (
        (0.12 + 0.75 * smooth((x - cx + 26) / 66)) * (1 - 0.7 * smooth((y - 330) / 260))
    )  # noqa: E731
    p.form(
        [(cx - 38, h), (cx - 38, 236), (cx + 38, 236), (cx + 38, h)],
        "#b4c6d2",
        stone,
        angle=0,
        ink=ink,
        edge=2,
    )
    for k in (-26, -13, 0, 13, 26):
        p.line([(cx + k, 250), (cx + k, 620)], 2.2, ink, taper=False, amount=0.75)
    for y in (300, 372, 444, 516):
        p.line([(cx - 38, y), (cx + 38, y)], 3, ink, taper=False, amount=0.8)
    p.form(
        [(cx - 47, 238), (cx - 47, 148), (cx + 47, 148), (cx + 47, 238)],
        "#c2d0d9",
        stone,
        angle=0,
        ink=ink,
        edge=2.2,
    )
    turn = np.linspace(0, 2 * np.pi, 72)
    p.form(
        [(cx + 35 * np.cos(a), 193 + 35 * np.sin(a)) for a in turn],
        "#f6ead0",
        0.0,
        ink=ink,
        edge=3.4,
    )
    p.form(
        [(cx + 28 * np.cos(a), 193 + 28 * np.sin(a)) for a in turn],
        "#f6ead0",
        0.0,
        ink=ink,
        edge=1.2,
    )
    for a in np.linspace(0, 2 * np.pi, 13)[:-1]:
        p.line(
            [
                (cx + 29 * np.cos(a), 193 + 29 * np.sin(a)),
                (cx + 34 * np.cos(a), 193 + 34 * np.sin(a)),
            ],
            2.6,
            ink,
            taper=False,
        )
    p.line([(cx, 193), (cx - 11, 179)], 4, BLACK, taper=False)
    p.line([(cx, 193), (cx + 15, 173)], 2.8, BLACK, taper=False)
    p.form(
        [(cx - 51, 150), (cx - 51, 140), (cx + 51, 140), (cx + 51, 150)],
        "#c2d0d9",
        0.3,
        ink=ink,
        edge=2,
    )
    roof = lambda x, y: 0.35 + 0.65 * smooth((x - cx + 30) / 70)  # noqa: E731
    p.form(
        [(cx - 46, 140), (cx - 27, 92), (cx + 27, 92), (cx + 46, 140)],
        LEISURE,
        roof,
        angle=0,
        ink=ink,
        edge=2,
    )
    p.form(
        [(cx - 25, 92), (cx - 25, 68), (cx + 25, 68), (cx + 25, 92)],
        "#c2d0d9",
        0.5,
        angle=90,
        ink=ink,
        edge=2,
    )
    p.form(
        [(cx - 28, 68), (cx - 13, 36), (cx, 8), (cx + 13, 36), (cx + 28, 68)],
        LEISURE,
        roof,
        angle=0,
        ink=ink,
        edge=2,
    )
    for k in (-1, 1):
        p.line([(cx + k * 47, 140), (cx + k * 47, 112)], 4, ink)
    fog(330, 600, 0.6)

    # ---- nearer and nearer
    row(500, 552, (70, 130), "#93afc2", "#465867", 0.66, 720, 0.95)
    fog(540, 720, 0.55, "#cfdce4")
    row(606, 664, (110, 190), "#6f8fa8", BLACK, 0.82, 860, 1.35)
    p.save("skyline.webp")


if __name__ == "__main__":
    wanted = sys.argv[1:] or ["detective", "skyline"]
    for name in wanted:
        globals()[name]()
