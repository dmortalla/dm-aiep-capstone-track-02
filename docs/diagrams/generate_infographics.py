#!/usr/bin/env python3
"""Deterministic generator for the two Track 2 S01 architecture infographics.

Outputs (written next to this script):
  enterprise-agentic-operations-platform.png
  security-trust-boundaries-human-approval.png

Usage:
  python generate_infographics.py             render both PNG files
  python generate_infographics.py --check     render in memory and compare with the PNG files on disk (no writes)
  python generate_infographics.py --dump-text print every text string drawn (for terminology review)

Requirements: Python 3 and Pillow. No network access. No other dependency.
Fonts: DejaVu Sans and DejaVu Sans Bold (fallback: Liberation Sans). The same
fonts are needed to reproduce the images pixel for pixel.

All labels come from the S01 documentation in docs/ (REQUIREMENTS.md,
ARCHITECTURE.md, ADR-001 to ADR-012). This is a reference design (evidence class
E0). The images claim no implementation, deployment, live test or verification.
Cloud services that are not owner-approved implementation choices are drawn with
a dashed orange border and a PROPOSED tag.
"""
import math
import os
import sys

from PIL import Image, ImageChops, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
SS = 2  # supersampling factor, the image is rendered at SS times the logical size

# ---- palette (deep navy engineering style) ----
BG_TOP = (4, 8, 20)
BG_BOT = (9, 17, 40)
PANEL = (11, 21, 46)
PANEL_HI = (13, 30, 58)
CYAN = (47, 211, 255)
CYAN_TXT = (118, 220, 255)
CYAN_DIM = (38, 96, 128)
WHITE = (255, 255, 255)
BLUE = (79, 157, 255)
PURPLE = (176, 140, 255)
GREEN = (70, 224, 160)
ORANGE = (255, 162, 74)
RED = (255, 92, 108)
GREEN_PANEL = (10, 36, 40)

FONT_REG = ["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/Library/Fonts/DejaVuSans.ttf",
            "C:/Windows/Fonts/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"]
FONT_BOLD = ["/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
             "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
             "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
             "/Library/Fonts/DejaVuSans-Bold.ttf",
             "C:/Windows/Fonts/DejaVuSans-Bold.ttf",
             "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"]


def _find(paths):
    for p in paths:
        if os.path.exists(p):
            return p
    raise SystemExit("No usable font found. Install DejaVu Sans or Liberation Sans.")


FONT_REG_PATH = _find(FONT_REG)
FONT_BOLD_PATH = _find(FONT_BOLD)


def mix(a, b, t):
    return tuple(int(round(a[i] * (1 - t) + b[i] * t)) for i in range(3))


class Canvas:
    def __init__(self, w, h, name):
        self.w, self.h, self.name = w, h, name
        self.img = Image.new("RGB", (w * SS, h * SS), BG_TOP)
        d = ImageDraw.Draw(self.img)
        for y in range(h * SS):
            d.line([(0, y), (w * SS, y)], fill=mix(BG_TOP, BG_BOT, y / (h * SS)))
        # faint blueprint grid
        grid = mix(BG_BOT, CYAN, 0.045)
        for x in range(0, w, 100):
            d.line([(x * SS, 0), (x * SS, h * SS)], fill=grid, width=1)
        for y in range(0, h, 100):
            d.line([(0, y * SS), (w * SS, y * SS)], fill=grid, width=1)
        self.d = d
        self._fonts = {}
        self.texts = []
        self.overflow = []

    # ---- helpers ----
    def s(self, v):
        return int(round(v * SS))

    def font(self, size, bold=False):
        k = (size, bold)
        if k not in self._fonts:
            self._fonts[k] = ImageFont.truetype(FONT_BOLD_PATH if bold else FONT_REG_PATH, self.s(size))
        return self._fonts[k]

    def tw(self, text, size, bold=False):
        return self.font(size, bold).getlength(text) / SS

    def wrap(self, text, size, maxw, bold=False):
        out = []
        for para in text.split("\n"):
            words, cur = para.split(" "), ""
            for wd in words:
                t = wd if not cur else cur + " " + wd
                if self.tw(t, size, bold) <= maxw:
                    cur = t
                else:
                    if cur:
                        out.append(cur)
                    cur = wd
            out.append(cur)
        return out

    def text(self, x, y, s, size, fill, bold=False, anchor="la"):
        self.texts.append(s)
        self.d.text((self.s(x), self.s(y)), s, font=self.font(size, bold), fill=fill, anchor=anchor)

    # ---- shapes ----
    def _rr_pts(self, x, y, w, h, r):
        pts = []
        for cx, cy, a0 in ((x + w - r, y + r, -90), (x + w - r, y + h - r, 0), (x + r, y + h - r, 90), (x + r, y + r, 180)):
            for i in range(7):
                a = math.radians(a0 + i * 15)
                pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
        pts.append(pts[0])
        return pts

    def dashed(self, pts, color, width=2, dash=14, gap=9):
        pos, on = 0.0, True
        for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
            L = math.hypot(x1 - x0, y1 - y0)
            if L == 0:
                continue
            t = 0.0
            while t < L:
                run = (dash if on else gap) - pos
                step = min(run, L - t)
                if on:
                    a = (x0 + (x1 - x0) * t / L, y0 + (y1 - y0) * t / L)
                    b = (x0 + (x1 - x0) * (t + step) / L, y0 + (y1 - y0) * (t + step) / L)
                    self.d.line([(self.s(a[0]), self.s(a[1])), (self.s(b[0]), self.s(b[1]))], fill=color, width=self.s(width))
                t += step
                pos += step
                if pos >= (dash if on else gap) - 1e-9:
                    on, pos = (not on), 0.0

    def box(self, x, y, w, h, border=CYAN, fill=PANEL, dashed=False, r=12, width=2, glow=True):
        if glow and not dashed:
            for grow, a in ((7, 0.07), (4, 0.15)):
                self.d.rounded_rectangle([self.s(x - grow), self.s(y - grow), self.s(x + w + grow), self.s(y + h + grow)],
                                         radius=self.s(r + grow), outline=mix(BG_BOT, border, a), width=self.s(3))
        self.d.rounded_rectangle([self.s(x), self.s(y), self.s(x + w), self.s(y + h)], radius=self.s(r), fill=fill)
        if dashed:
            self.dashed(self._rr_pts(x, y, w, h, r), border, width=width + 0.5)
        else:
            self.d.rounded_rectangle([self.s(x), self.s(y), self.s(x + w), self.s(y + h)], radius=self.s(r), outline=border, width=self.s(width))

    def tag(self, x_right, y, label, color=ORANGE):
        f = 17
        w = self.tw(label, f, True) + 20
        x = x_right - w
        self.d.rounded_rectangle([self.s(x), self.s(y), self.s(x + w), self.s(y + 26)], radius=self.s(13), fill=mix(PANEL, color, 0.18), outline=color, width=self.s(1.5))
        self.text(x + 10, y + 4, label, f, color, True)

    def panel(self, x, y, w, h, title, body=(), style="approved", icon=None, tag=None, tsize=27, bsize=21, fill=None, gap=7):
        border = {"approved": CYAN, "proposed": ORANGE, "untrusted": PURPLE, "human": GREEN, "dim": CYAN_DIM, "blocked": RED}[style]
        fl = fill or (GREEN_PANEL if style == "human" else PANEL)
        self.box(x, y, w, h, border=border, fill=fl, dashed=style in ("proposed", "untrusted"))
        pad = 20
        tx = x + pad
        if icon:
            icon_fn(self, icon, x + pad + 18, y + pad + 17, 34, {"human": GREEN, "proposed": ORANGE, "untrusted": PURPLE}.get(style, BLUE))
            tx = x + pad + 48
        tr = x + w - pad - (self.tw(tag, 17, True) + 24 if tag else 0)
        cy = y + pad - 2
        for ln in self.wrap(title, tsize, tr - tx, True):
            self.text(tx, cy, ln, tsize, WHITE, True)
            cy += tsize + 6
        cy += 4
        if tag:
            self.tag(x + w - pad, y + pad - 2, tag, ORANGE if style == "proposed" else border)
        for item in body:
            bullet = item.startswith("- ")
            s = item[2:] if bullet else item
            ind = 20 if bullet else 0
            for i, ln in enumerate(self.wrap(s, bsize, x + w - pad - (x + pad) - ind)):
                if bullet and i == 0:
                    self.text(x + pad, cy, "•", bsize, border if style != "dim" else CYAN)
                self.text(x + pad + ind, cy, ln, bsize, CYAN_TXT)
                cy += bsize + 6
            cy += gap
        if cy - gap > y + h - 10:
            self.overflow.append("%s: %s needs %d px, has %d" % (self.name, title, cy - gap - y, h - 10))

    def arrow(self, pts, color=WHITE, width=2, dashed=False, head=True, label=None, lpos=0.5, blocked=False):
        if dashed:
            self.dashed(pts, color, width)
        else:
            self.d.line([(self.s(px), self.s(py)) for px, py in pts], fill=color, width=self.s(width), joint="curve")
        if head:
            (x0, y0), (x1, y1) = pts[-2], pts[-1]
            a = math.atan2(y1 - y0, x1 - x0)
            n = 13
            p = [(x1, y1), (x1 - n * math.cos(a - 0.4), y1 - n * math.sin(a - 0.4)), (x1 - n * math.cos(a + 0.4), y1 - n * math.sin(a + 0.4))]
            self.d.polygon([(self.s(px), self.s(py)) for px, py in p], fill=color)
        if blocked:
            (x0, y0), (x1, y1) = pts[-2], pts[-1]
            a = math.atan2(y1 - y0, x1 - x0)
            cx, cy = x1 - 26 * math.cos(a), y1 - 26 * math.sin(a)
            for dx, dy in ((1, 1), (1, -1)):
                self.d.line([(self.s(cx - 9 * dx), self.s(cy - 9 * dy)), (self.s(cx + 9 * dx), self.s(cy + 9 * dy))], fill=RED, width=self.s(4))
        if label:
            segs = list(zip(pts, pts[1:]))
            lens = [math.hypot(b[0] - a[0], b[1] - a[1]) for a, b in segs]
            target, acc = sum(lens) * lpos, 0
            for (a, b), L in zip(segs, lens):
                if acc + L >= target:
                    t = (target - acc) / L
                    self.chip(a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, label, RED if blocked else color)
                    break
                acc += L

    def chip(self, cx, cy, label, color=WHITE, size=17):
        w = self.tw(label, size) + 16
        self.d.rounded_rectangle([self.s(cx - w / 2), self.s(cy - 13), self.s(cx + w / 2), self.s(cy + 13)], radius=self.s(7), fill=BG_BOT, outline=mix(BG_BOT, color, 0.55), width=self.s(1))
        self.text(cx, cy, label, size, color, anchor="mm")

    def save(self, path):
        out = self.img.resize((self.w, self.h), Image.LANCZOS)
        out.save(path, "PNG", optimize=True)
        return out


# ---- icons (simple vector pictograms) ----
def icon_fn(c, kind, cx, cy, size, col):
    d, s = c.d, c.s
    r = size / 2
    lw = s(2.6)
    if kind == "person":
        d.ellipse([s(cx - r * .28), s(cy - r * .85), s(cx + r * .28), s(cy - r * .3)], outline=col, width=lw)
        d.pieslice([s(cx - r * .7), s(cy - r * .05), s(cx + r * .7), s(cy + r * 1.2)], 180, 360, outline=col, width=lw)
    elif kind == "gear":
        d.ellipse([s(cx - r * .55), s(cy - r * .55), s(cx + r * .55), s(cy + r * .55)], outline=col, width=lw)
        d.ellipse([s(cx - r * .2), s(cy - r * .2), s(cx + r * .2), s(cy + r * .2)], outline=col, width=lw)
        for i in range(8):
            a = math.radians(i * 45)
            d.line([(s(cx + r * .55 * math.cos(a)), s(cy + r * .55 * math.sin(a))), (s(cx + r * .9 * math.cos(a)), s(cy + r * .9 * math.sin(a)))], fill=col, width=s(4))
    elif kind == "shield":
        pts = [(cx, cy - r), (cx + r * .8, cy - r * .6), (cx + r * .8, cy + r * .1), (cx, cy + r), (cx - r * .8, cy + r * .1), (cx - r * .8, cy - r * .6)]
        d.polygon([(s(a), s(b)) for a, b in pts], outline=col, width=lw)
        d.line([(s(cx - r * .35), s(cy)), (s(cx - r * .05), s(cy + r * .3)), (s(cx + r * .4), s(cy - r * .25))], fill=col, width=lw)
    elif kind == "db":
        d.ellipse([s(cx - r * .7), s(cy - r * .9), s(cx + r * .7), s(cy - r * .4)], outline=col, width=lw)
        d.line([(s(cx - r * .7), s(cy - r * .65)), (s(cx - r * .7), s(cy + r * .65))], fill=col, width=lw)
        d.line([(s(cx + r * .7), s(cy - r * .65)), (s(cx + r * .7), s(cy + r * .65))], fill=col, width=lw)
        d.arc([s(cx - r * .7), s(cy + r * .4), s(cx + r * .7), s(cy + r * .9)], 0, 180, fill=col, width=lw)
        d.arc([s(cx - r * .7), s(cy - r * .1), s(cx + r * .7), s(cy + r * .4)], 0, 180, fill=col, width=lw)
    elif kind == "cloud":
        d.arc([s(cx - r * .9), s(cy - r * .2), s(cx - r * .1), s(cy + r * .6)], 90, 270, fill=col, width=lw)
        d.arc([s(cx - r * .5), s(cy - r * .85), s(cx + r * .5), s(cy + r * .2)], 160, 360, fill=col, width=lw)
        d.arc([s(cx + r * .1), s(cy - r * .4), s(cx + r * .9), s(cy + r * .6)], 270, 90, fill=col, width=lw)
        d.line([(s(cx - r * .5), s(cy + r * .6)), (s(cx + r * .5), s(cy + r * .6))], fill=col, width=lw)
    elif kind == "lock":
        d.rounded_rectangle([s(cx - r * .6), s(cy - r * .1), s(cx + r * .6), s(cy + r * .8)], radius=s(3), outline=col, width=lw)
        d.arc([s(cx - r * .38), s(cy - r * .85), s(cx + r * .38), s(cy + r * .1)], 180, 360, fill=col, width=lw)
        d.ellipse([s(cx - r * .09), s(cy + r * .2), s(cx + r * .09), s(cy + r * .38)], fill=col)
    elif kind == "doc":
        d.rectangle([s(cx - r * .6), s(cy - r * .85), s(cx + r * .6), s(cy + r * .85)], outline=col, width=lw)
        for i in range(3):
            d.line([(s(cx - r * .35), s(cy - r * .4 + i * r * .4)), (s(cx + r * .35), s(cy - r * .4 + i * r * .4))], fill=col, width=s(2))
    elif kind == "alert":
        d.polygon([(s(cx), s(cy - r * .9)), (s(cx + r * .9), s(cy + r * .7)), (s(cx - r * .9), s(cy + r * .7))], outline=col, width=lw)
        d.line([(s(cx), s(cy - r * .35)), (s(cx), s(cy + r * .2))], fill=col, width=s(3))
        d.ellipse([s(cx - 2), s(cy + r * .38), s(cx + 2), s(cy + r * .38 + 4)], fill=col)
    elif kind == "agent":
        d.rounded_rectangle([s(cx - r * .75), s(cy - r * .55), s(cx + r * .75), s(cy + r * .65)], radius=s(6), outline=col, width=lw)
        d.line([(s(cx), s(cy - r * .55)), (s(cx), s(cy - r * .9))], fill=col, width=lw)
        for dx in (-.3, .3):
            d.ellipse([s(cx + r * dx - 3), s(cy - 3), s(cx + r * dx + 3), s(cy + 3)], fill=col)
    elif kind == "plug":
        d.line([(s(cx - r * .9), s(cy)), (s(cx - r * .2), s(cy))], fill=col, width=lw)
        d.rectangle([s(cx - r * .2), s(cy - r * .5), s(cx + r * .3), s(cy + r * .5)], outline=col, width=lw)
        for dy in (-.25, .25):
            d.line([(s(cx + r * .3), s(cy + r * dy)), (s(cx + r * .9), s(cy + r * dy))], fill=col, width=lw)
    elif kind == "eye":
        d.arc([s(cx - r * .95), s(cy - r * .7), s(cx + r * .95), s(cy + r * .7)], 180, 360, fill=col, width=lw)
        d.arc([s(cx - r * .95), s(cy - r * .7), s(cx + r * .95), s(cy + r * .7)], 0, 180, fill=col, width=lw)
        d.ellipse([s(cx - r * .25), s(cy - r * .25), s(cx + r * .25), s(cy + r * .25)], outline=col, width=lw)
    elif kind == "gate":
        d.rectangle([s(cx - r * .8), s(cy - r * .6), s(cx + r * .8), s(cy + r * .6)], outline=col, width=lw)
        d.line([(s(cx - r * .3), s(cy - r * .6)), (s(cx - r * .3), s(cy + r * .6))], fill=col, width=lw)
        d.line([(s(cx + r * .3), s(cy - r * .6)), (s(cx + r * .3), s(cy + r * .6))], fill=col, width=lw)
    elif kind == "hex":
        pts = [(cx + r * math.cos(math.radians(60 * i + 30)), cy + r * math.sin(math.radians(60 * i + 30))) for i in range(6)]
        d.polygon([(s(a), s(b)) for a, b in pts], outline=col, width=lw)
        d.ellipse([s(cx - r * .3), s(cy - r * .3), s(cx + r * .3), s(cy + r * .3)], outline=col, width=lw)
    elif kind == "key":
        d.ellipse([s(cx - r * .9), s(cy - r * .35), s(cx - r * .2), s(cy + r * .35)], outline=col, width=lw)
        d.line([(s(cx - r * .2), s(cy)), (s(cx + r * .9), s(cy))], fill=col, width=lw)
        d.line([(s(cx + r * .6), s(cy)), (s(cx + r * .6), s(cy + r * .35))], fill=col, width=lw)


def title_block(c, title, subtitle):
    icon_fn(c, "hex", 96, 84, 70, CYAN)
    c.text(150, 38, title, 56, WHITE, True)
    c.text(152, 106, subtitle, 25, CYAN_TXT)


def legend(c, x, y, w, items):
    c.box(x, y, w, 104, border=CYAN_DIM, fill=PANEL, glow=False, r=10, width=1)
    cols = [(x + 22, y + 16), (x + 22, y + 58), (x + 22 + w // 2, y + 16), (x + 22 + w // 2, y + 58)]
    for (px, py), (kind, label) in zip(cols, items):
        if kind == "solid":
            c.d.rounded_rectangle([c.s(px), c.s(py + 3), c.s(px + 38), c.s(py + 23)], radius=c.s(4), outline=CYAN, width=c.s(2))
        elif kind == "proposed":
            c.dashed([(px, py + 3), (px + 38, py + 3), (px + 38, py + 23), (px, py + 23), (px, py + 3)], ORANGE, 2.2, 7, 5)
        elif kind == "untrusted":
            c.dashed([(px, py + 3), (px + 38, py + 3), (px + 38, py + 23), (px, py + 23), (px, py + 3)], PURPLE, 2.2, 7, 5)
        elif kind == "human":
            c.d.rounded_rectangle([c.s(px), c.s(py + 3), c.s(px + 38), c.s(py + 23)], radius=c.s(4), outline=GREEN, width=c.s(2))
        elif kind == "flow":
            c.arrow([(px, py + 13), (px + 38, py + 13)], WHITE, 2)
        elif kind == "callback":
            c.arrow([(px, py + 13), (px + 38, py + 13)], WHITE, 2, dashed=True)
        elif kind == "blocked":
            c.arrow([(px, py + 13), (px + 38, py + 13)], RED, 2, dashed=True, blocked=True)
        c.text(px + 50, py + 1, label, 18, CYAN_TXT)


# =====================================================================
# Infographic 1: Enterprise Agentic Operations Platform
# =====================================================================
def infographic_1():
    W, H = 2800, 2550
    c = Canvas(W, H, "platform")
    title_block(c, "Enterprise Agentic Operations Platform", "Module 11 · Track 2 · AI Operations Automation Platform (Power Automate + agents)")
    legend(c, 1960, 36, 780, [("solid", "Owner-approved direction"), ("proposed", "PROPOSED, not owner-approved"),
                              ("flow", "Control and data flow"), ("callback", "Status-only callback")])

    # --- Row A: actors and signal sources ---
    ya, ha = 170, 215
    c.panel(60, ya, 610, ha, "Signal sources", ["Alerting and ticketing systems. Machine or human submitters, authenticated, schema-validated, tenant-scoped and deduplicated by source event ID."], icon="alert")
    c.panel(730, ya, 610, ha, "Course reviewer", ["One command, deterministic mode, no API keys. Runs scenarios SCN-01 to SCN-08 and writes a machine-readable results file."], icon="person")
    c.panel(1400, ya, 610, ha, "Operator / Approver / Viewer", ["Per-tenant roles, deny by default. Humans approve and reject through the application."], icon="person")
    c.panel(2070, ya, 670, ha, "Streamlit UI (presentation only)", ["Typed API client only. No business logic, provider calls or secrets. The server authorizes every action again. Cannot enable live mode."], icon="doc")
    c.arrow([(2010, ya + 105), (2070, ya + 105)])

    # --- API bar ---
    yb = 450
    c.panel(60, yb, 2680, 100, "Application API: authentication, input limits, idempotency keys",
            ["Tenant and role come from the authenticated principal, never from request content or model output."], icon="gate", tsize=26, bsize=21)
    c.arrow([(365, ya + ha), (365, yb)])
    c.arrow([(1035, ya + ha), (1035, yb)], label="one command")
    c.arrow([(2405, ya + ha), (2405, yb)], label="typed client")

    # --- Lifecycle ---
    yl = 600
    c.arrow([(1400, yb + 100), (1400, yl)])
    steps = [("1  Detect", "Validated, tenant-scoped, deduplicated signal"),
             ("2  Understand", "Triage and Context agents, RAG with citations"),
             ("3  Decide", "Planning agent proposes catalog actions. Deterministic policy decides."),
             ("4  Approve", "Independent human approval before every side effect"),
             ("5  Act", "Idempotent dispatch through the action adapter"),
             ("6  Verify", "Independent read path checks the outcome")]
    xs = [60 + i * 452 for i in range(6)]
    for x, (h, d_) in zip(xs, steps):
        c.panel(x, yl, 420, 170, h, [d_], tsize=32, bsize=21, fill=PANEL_HI)
    for i in range(5):
        c.arrow([(xs[i] + 420, yl + 85), (xs[i + 1], yl + 85)])
    # agents / non-agents under the phases
    yc, hc = 800, 165
    bw = 204
    chips = [
        (xs[0], 420, "Intake (no agent)", "Typed, schema-validated. Creates one workflow per source event.", "dim", "gate"),
        (xs[1], bw, "Triage", "Tools: none, or read-only lookup", "approved", "agent"),
        (xs[1] + 216, bw, "Context", "Tools: retrieval and read-only MCP tools", "approved", "agent"),
        (xs[2], bw, "Planning", "Tools: none. The catalog is data.", "approved", "agent"),
        (xs[2] + 216, bw, "Risk/Policy", "Tools: none. Advisory only.", "approved", "agent"),
        (xs[3], 420, "Human approver (HITL)", "Authenticated human, independent of the submitter, trigger and plan editor.", "human", "person"),
        (xs[4], 420, "Not an agent", "The workflow engine dispatches approved steps. Application code, no model.", "dim", "gear"),
        (xs[5], 420, "Verification", "Tools: read-only status tools. Independent read path.", "approved", "agent"),
    ]
    for x, w, t, b, st, ic in chips:
        c.panel(x, yc, w, hc, t, [b], style=st, icon=ic if w > 300 else None, tsize=23 if w < 300 else 25, bsize=18, gap=4)
    mut = mix(BG_BOT, CYAN, 0.5)
    for i in range(6):
        cx = xs[i] + 210
        c.arrow([(cx, yl + 150), (cx, yc)], color=mut, width=1.5, head=False)
    c.text(60, yc + hc + 14, "FIVE BOUNDED AGENTS: typed outputs, fixed tool scopes, step, token and time budgets.", 20, CYAN_TXT, True)
    c.text(60, yc + hc + 42, "Any error, invalid output or budget overrun escalates to a human. Agents cannot call each other or change state.", 20, CYAN_TXT)

    # --- Core + externals ---
    yk = 1070
    c.arrow([(1400, yc + hc), (1400, yk)], label="orchestrated and enforced by the core", lpos=0.62)
    c.panel(60, yk, 1700, 530, "Application-owned core", [], icon="gear", tsize=30)
    inner = [
        ("Orchestrator (deterministic code)", "Calls the agents in lifecycle order and applies budgets. Escalates on failure."),
        ("Workflow engine", "Explicit state machine, durable state, optimistic concurrency, idempotency keys, restart and resume."),
        ("Policy engine + HITL approvals", "Deterministic. Uses the validated plan, action catalog, resource inventory and tenant policy. Agent narrative never decides."),
        ("AuthN/AuthZ, RBAC, tenant isolation", "Tenant from the authenticated principal only. Target-resource authorizer checks ownership and scope."),
        ("Tool harness and retrieval", "Tool allowlist, per-agent scopes, validated I/O, MCP pinning. Filter-then-rank retrieval with provenance."),
        ("Append-only audit and telemetry", "Mode label on every record. OpenTelemetry traces, redacted logs, cost metrics."),
    ]
    for i, (t, b) in enumerate(inner):
        c.panel(90 + (i % 3) * 555, yk + 70 + (i // 3) * 225, 530, 205, t, [b], tsize=22, bsize=19, fill=PANEL_HI, gap=4)

    xr, wr = 1900, 840
    c.panel(xr, yk, wr, 170, "Power Automate: action adapter, not authority", ["Receives approved, idempotent dispatches. Sends authenticated status-only callbacks. Cannot approve, change a plan or mark a workflow verified."], icon="plug", tsize=24, bsize=19)
    c.panel(xr, yk + 205, wr, 95, "Target systems", ["Acted on by Power Automate flows."], icon="db", tsize=24, bsize=19)
    c.panel(xr, yk + 325, wr, 95, "Vertex AI", ["Models and embeddings in live mode (live adapters in S10)."], icon="cloud", tsize=24, bsize=19)
    c.panel(xr, yk + 440, wr, 90, "Allowlisted MCP servers", ["Read-only tools. Pinned, schema-fingerprinted."], icon="plug", tsize=24, bsize=19)
    c.arrow([(1760, yk + 40), (xr, yk + 40)], label="dispatch")
    c.arrow([(xr, yk + 125), (1760, yk + 125)], dashed=True, label="callback")
    c.arrow([(2320, yk + 170), (2320, yk + 205)])
    c.arrow([(1760, yk + 252), (xr, yk + 252)], label="verify read", color=GREEN)
    c.arrow([(1760, yk + 372), (xr, yk + 372)], label="models")
    c.arrow([(1760, yk + 485), (xr, yk + 485)], label="tools")

    # --- Modes ---
    ym = 1650
    hm = 400
    c.arrow([(1400, yk + 530), (1400, ym)])
    c.panel(60, ym, 930, hm, "Deterministic mode (default)", [
        "- No API keys and no network calls to model, embedding, Power Automate or cloud providers",
        "- Scripted fixture model and deterministic embeddings",
        "- Power Automate simulator with fault modes (timeout, error, false success)",
        "- Fixture MCP server and fixture resource inventory",
        "- Local store (PROPOSED: SQLite) and in-memory telemetry",
        "- Reviewer-executable: scenario suite SCN-01 to SCN-08"], icon="check" if False else "shield", tsize=28)
    c.panel(1050, ym, 700, hm, "Same core code path", [
        "Orchestration, policy, authorization and workflow code are identical in both modes. Only the adapters differ, and only the composition root selects them.",
        "Fail closed: a live provider failure escalates. No silent fallback between modes.",
        "The mode is labeled in every audit record, trace, results file and the UI."], icon="gear", tsize=28)
    c.panel(1810, ym, 930, hm, "Live mode (opt-in, explicitly authorized)", [
        "- Server-side configuration AND a live authorization record",
        "- The record is created out of band by an authenticated human admin. It is audited and integrity-protected. Runtime identities cannot create, extend or modify it.",
        "- Names the tenant, allowed providers, budget and expiry. Fails closed.",
        "- Never enabled by the UI, the API or model output",
        "- Vertex AI, Power Automate, managed store (PROPOSED: Cloud SQL), validated resource inventory source"], icon="lock", tsize=28)
    c.arrow([(1050, ym + 210), (990, ym + 210)])
    c.arrow([(1750, ym + 210), (1810, ym + 210)])

    # --- GCP band ---
    yg = 2090
    hg = 330
    c.arrow([(1400, ym + hm), (1400, yg)], label="reference deployment (S14)")
    c.box(60, yg, 2680, hg, border=CYAN, fill=mix(PANEL, BG_BOT, 0.4))
    icon_fn(c, "cloud", 96, yg + 36, 36, BLUE)
    c.text(130, yg + 18, "GCP reference deployment (S14)", 28, WHITE, True)
    c.text(740, yg + 24, "The reference cloud is owner-approved. Services tagged PROPOSED are not owner-approved implementation choices.", 20, CYAN_TXT)
    svcs = [("Cloud Run: Streamlit UI", "Service account ui-sa. Cannot reach the database, secrets or providers directly.", "PROPOSED", "proposed"),
            ("Cloud Run: API + workers", "Service account api-sa. Holds the database, secret and provider access.", "PROPOSED", "proposed"),
            ("Cloud SQL PostgreSQL", "State, audit and pgvector.", "PROPOSED", "proposed"),
            ("Secret Manager", "Server-side secrets.", "PROPOSED", "proposed"),
            ("Vertex AI", "Models and embeddings. Named by approved story S10.", None, "approved"),
            ("Cloud Trace / Monitoring / Logging", "OpenTelemetry export.", "PROPOSED", "proposed"),
            ("Artifact Registry", "Container images.", "PROPOSED", "proposed")]
    sw, gaps = 330, [110, 40, 40, 40, 40, 40]
    x = 90
    pos = []
    for i, (t, b, tg, st) in enumerate(svcs):
        c.panel(x, yg + 70, sw, 200, t, [b], style=st, tag=tg, tsize=21, bsize=18, gap=4, fill=PANEL)
        pos.append(x)
        x += sw + (gaps[i] if i < 6 else 0)
    c.arrow([(pos[0] + sw, yg + 170), (pos[1], yg + 170)], label="API calls")
    c.text(90, yg + 285, "Infrastructure as code (PROPOSED: Terraform). Per-service least-privilege service accounts, no basic Owner or Editor roles. Power Automate runs in the Microsoft cloud, outside GCP.", 20, CYAN_TXT)

    c.text(60, 2452, "Reference design (E0), not deployed.", 34, WHITE, True)
    c.text(60, 2498, "No implementation, deployment, live test or verification is claimed. Sources: docs/REQUIREMENTS.md, docs/ARCHITECTURE.md, docs/adr/ADR-001 to ADR-012. PROPOSED items are not owner-approved until confirmed.", 19, CYAN_TXT)
    return c


# =====================================================================
# Infographic 2: Security, Trust Boundaries and Human Approval
# =====================================================================
def infographic_2():
    W, H = 2800, 2560
    c = Canvas(W, H, "security")
    title_block(c, "Security, Trust Boundaries and Human Approval", "Enterprise Agentic Operations Platform · Track 2")
    legend(c, 1960, 36, 780, [("solid", "Trusted application authority"), ("untrusted", "Untrusted data (validated only)"),
                              ("human", "Human approval gate"), ("blocked", "Blocked: cannot approve")])

    # --- Untrusted zone ---
    yu = 160
    c.box(60, yu, 2680, 440, border=PURPLE, fill=mix(PANEL, BG_BOT, 0.55), dashed=True)
    icon_fn(c, "alert", 96, yu + 32, 34, PURPLE)
    c.text(130, yu + 14, "UNTRUSTED: validated data only, never authority", 28, WHITE, True)
    ch = [("Signals", "Alerting and ticketing; machine or human submitters.", "Authenticate the submitter, schema validation, size and rate limits, dedupe by source event ID."),
          ("API request bodies", "Operator, approver and reviewer requests.", "Authentication, schema validation, input limits. Tenant and role are never taken from the body."),
          ("LLM outputs", "Agent proposals and narrative.", "Strict schema, action catalog check. Invalid output fails closed and escalates."),
          ("Retrieved documents (RAG)", "Runbooks and knowledge articles.", "Delimited data with provenance. Tenant and access filter before ranking. Cannot trigger tools."),
          ("Tool and MCP results", "Results and tool descriptions.", "Pinned, allowlisted servers. Schema fingerprint blocks drift. Schema and size validation. Read-only."),
          ("Power Automate callbacks", "Status reports from flows.", "Signature, replay check, tenant-bound. Status only."),
          ("Target-system observations", "Verification reads.", "Validated and treated as untrusted data.")]
    cw, cg = 358, 19
    for i, (t, d_, ctl) in enumerate(ch):
        x = 90 + i * (cw + cg - 2 + 0)
        c.panel(x, yu + 66, cw - 4, 340, t, [d_, "CONTROL: " + ctl], style="untrusted", tsize=22, bsize=19, gap=10, fill=PANEL)
    # gate bar
    yg = 660
    for i in range(7):
        x = 90 + i * (cw + cg - 2) + (cw - 4) // 2
        c.arrow([(x, yu + 406), (x, yg)], color=PURPLE, width=2)
    c.box(60, yg, 2680, 76, border=CYAN, fill=PANEL_HI)
    icon_fn(c, "gate", 100, yg + 38, 36, CYAN)
    c.text(140, yg + 12, "INPUT AND SCHEMA VALIDATION", 26, WHITE, True)
    c.text(700, yg + 16, "Untrusted data never grants permissions, picks a tenant, approves or enables live mode. Later steps re-check each control.", 21, CYAN_TXT)
    c.text(700, yg + 44, "Separate controls follow: tenant and target authorization, policy, independent approval, pre-dispatch revalidation, outcome verification.", 19, CYAN_TXT)

    # --- Trusted zone ---
    yt = 790
    zh = 1540
    c.box(60, yt, 2680, zh, border=CYAN, fill=mix(PANEL, BG_BOT, 0.6))
    icon_fn(c, "shield", 96, yt + 32, 34, BLUE)
    c.text(130, yt + 14, "TRUSTED: application authority", 28, WHITE, True)
    sx, sw = 790, 1090
    mx = sx + sw // 2
    steps = [
        (yt + 70, 150, "1 · Identity, tenant and role", ["Authenticated principal, human or machine. The tenant comes from the principal only. Per-tenant RBAC, deny by default."], "approved", "key"),
        (yt + 260, 185, "2 · Target resource ownership and scope check", ["Tenant resource inventory is authoritative and never agent output. Checked before policy, before dispatch and before compensation dispatch. Not found, stale or ambiguous fails closed."], "approved", "db"),
        (yt + 485, 185, "3 · Deterministic policy engine", ["Evaluates the validated, catalog-checked plan with the authoritative catalog, inventory and tenant policy. Agent narrative, confidence and self-assessed risk never determine authorization."], "approved", "gear"),
        (yt + 710, 365, "4 · Independent human approval (HITL)", [
            "Required before every external side effect, including every compensation action. No policy exception.",
            "- Bound to the exact workflow, plan or compensation plan hash and version, tenant, target resource, action and expiry",
            "- The approver holds the approver role in the tenant and is independent of the submitter, the trigger and the plan editor",
            "- A failed, expired or absent approval prevents dispatch",
            "- A stored approval that fails integrity or authorization checks escalates"], "human", "person"),
        (yt + 1115, 165, "5 · Approved, idempotent dispatch", ["Idempotency key from workflow, step and plan hash. Compensation uses a separate key. Approval and target are re-checked immediately before dispatch."], "approved", "plug"),
        (yt + 1320, 175, "6 · Independent outcome verification", ["Independent read path, not the adapter's success report. A failed check waits for compensation approval or escalates to a human. Never VERIFIED on a false success."], "approved", "eye"),
    ]
    for y, h, t, b, st, ic in steps:
        c.panel(sx, y, sw, h, t, b, style=st, icon=ic, tsize=25, bsize=20, gap=5, fill=PANEL_HI if st != "human" else GREEN_PANEL)
    ys = [s[0] for s in steps]
    hs = [s[1] for s in steps]
    for i in range(5):
        c.arrow([(mx, ys[i] + hs[i]), (mx, ys[i + 1])], color=GREEN if i == 2 or i == 3 else WHITE)
    c.arrow([(mx, 660 + 76), (mx, ys[0])])

    # left column
    lx, lw_ = 90, 570
    c.panel(lx, ys[0], lw_, 385, "Server-side secrets and least privilege", [
        "- Secrets stay on the server. They never reach the UI, models, logs, traces or audit records",
        "- The Streamlit UI is presentation only. The server authorizes every action again",
        "- Per-service least-privilege identities. No basic Owner or Editor roles"], icon="lock", tsize=24, bsize=20)
    c.panel(lx, ys[2] - 10, lw_, 215, "Fail closed", [
        "Invalid LLM output, budget overrun, error, timeout, failed target check or approval integrity failure leads to ESCALATED. A human takes over. Never an automatic action."], icon="alert", tsize=24, bsize=20)
    c.panel(lx, ys[3] + 10, lw_, 215, "Independent human approver", [
        "Authenticated human with the approver role. Approves or rejects only through the application API."], style="human", icon="person", tsize=24, bsize=20)
    c.panel(lx, ys[3] + 245, lw_, 125, "Machine principals cannot approve", [
        "Service accounts, signal sources and workers hold no approver or admin role."], style="blocked", icon="lock", tsize=22, bsize=19, gap=3)
    c.panel(lx, ys[4] - 5, lw_, 405, "Out-of-band live authorization", [
        "- Created only by an authenticated human admin, outside the runtime service, UI, API and agents",
        "- Names the tenant, allowed providers, budget and expiry. Audited, integrity-protected, verified at every use",
        "- Runtime identities cannot create, extend or modify it. Live mode fails closed"], icon="key", tsize=24, bsize=20)
    c.arrow([(lx + lw_, ys[3] + 110), (sx, ys[3] + 110)], color=GREEN, label="decision", lpos=0.5)
    c.arrow([(lx + lw_, ys[3] + 308), (sx - 28, ys[3] + 308)], color=RED, dashed=True, blocked=True)
    c.arrow([(lx + lw_, ys[4] + 90), (sx, ys[4] + 90)], label="live only")

    # right column
    rx, rw = 2040, 670
    c.panel(rx, ys[0], rw, 385, "Append-only audit and telemetry", [
        "- Every transition, agent output, policy decision, approval, dispatch and verification is recorded with tenant, actor, mode and correlation ID",
        "- The mode label is in every audit record, trace and results file",
        "- Updates and deletes are refused through the application layer"], icon="doc", tsize=24, bsize=20)
    c.panel(rx, ys[2] - 10, rw, 310, "Compensation follows the same rules", [
        "Failed verification waits for compensation approval. Every external side-effecting compensation needs independent human approval bound to the exact compensation plan, tenant, target, action and expiry, with its own idempotency key."], style="human", icon="shield", tsize=24, bsize=20)
    c.arrow([(rx, ys[2] + 140), (1960, ys[2] + 140), (1960, ys[3] + 190), (sx + sw, ys[3] + 190)], color=GREEN, label="same gate", lpos=0.42)
    c.panel(rx, ys[4] - 5, rw, 170, "Power Automate: action adapter, no authority", [
        "Runs approved catalog actions only. Cannot approve, change a plan, change policy or mark a workflow verified."], icon="plug", tsize=23, bsize=19, gap=3)
    c.panel(rx, ys[5] - 5, rw, 130, "Target systems", ["Acted on by Power Automate flows."], icon="db", tsize=23, bsize=19)
    c.arrow([(sx + sw, ys[4] + 45), (rx, ys[4] + 45)], label="dispatch")
    c.arrow([(rx, ys[4] + 115), (sx + sw, ys[4] + 115)], dashed=True, label="status-only")
    c.arrow([(rx + rw // 2, ys[4] + 165), (rx + rw // 2, ys[5] - 5)])
    c.arrow([(rx, ys[5] + 60), (sx + sw, ys[5] + 60)], color=GREEN, label="read path")
    # blocked: Power Automate -> approval
    c.arrow([(rx + rw - 80, ys[4] - 5), (rx + rw - 80, ys[3] + 300), (sx + sw + 28, ys[3] + 300)], color=RED, dashed=True, blocked=True, label="cannot approve", lpos=0.8)

    c.text(60, 2362, "Reference design (E0), not deployed.", 34, WHITE, True)
    c.text(60, 2408, "These are design requirements from the S01 documentation. Nothing shown here is implemented, deployed or verified.", 20, CYAN_TXT)
    c.text(60, 2440, "Sources: REQUIREMENTS.md (FR-05, REL-06, SEC-01 to SEC-05, PA-02, MCP-03, DM-02), ARCHITECTURE.md sections 4.2 and 7, ADR-002, ADR-004, ADR-005, ADR-007, ADR-008, ADR-009.", 20, CYAN_TXT)
    c.text(60, 2472, "Cloud services and their PROPOSED status are shown in the Enterprise Agentic Operations Platform infographic.", 20, CYAN_TXT)
    return c


OUTPUTS = [("enterprise-agentic-operations-platform.png", infographic_1),
           ("security-trust-boundaries-human-approval.png", infographic_2)]


def main(argv):
    check = "--check" in argv
    dump = "--dump-text" in argv
    status = 0
    for fname, fn in OUTPUTS:
        c = fn()
        if c.overflow:
            print("TEXT OVERFLOW:")
            for o in c.overflow:
                print("  " + o)
            status = 1
        if dump:
            print("== " + fname)
            for t in c.texts:
                print(t)
            continue
        path = os.path.join(HERE, fname)
        if check:
            img = c.img.resize((c.w, c.h), Image.LANCZOS)
            if not os.path.exists(path):
                print("MISSING " + fname)
                status = 1
                continue
            old = Image.open(path).convert("RGB")
            same = old.size == img.size and ImageChops.difference(old, img).getbbox() is None
            print(("OK       " if same else "MISMATCH ") + fname + " %dx%d" % img.size)
            status = status or (0 if same else 1)
        else:
            out = c.save(path)
            print("wrote %s %dx%d" % (fname, out.size[0], out.size[1]))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
