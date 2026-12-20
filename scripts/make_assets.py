#!/usr/bin/env python3
"""Regenerates every image in docs/assets from REAL data (benchmark results and the actual demo output).
Dev-only dependency: matplotlib  (pip install matplotlib).  Usage: python scripts/make_assets.py
"""
import os
import subprocess
import sys
import textwrap

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Circle, FancyArrowPatch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from mcpguard.eval import benchmark  # noqa: E402

OUT = os.path.join(ROOT, "docs", "assets")
os.makedirs(OUT, exist_ok=True)
BG, PANEL, LINE, FG, MUT = "#0d1117", "#161b22", "#30363d", "#e6edf3", "#8b949e"
BLUE, GREEN, RED, YEL, PURPLE = "#58a6ff", "#3fb950", "#f85149", "#d29922", "#bc8cff"
MONO = "DejaVu Sans Mono"
plt.rcParams.update({"font.family": "DejaVu Sans", "text.color": FG, "axes.labelcolor": FG})


def save(fig, name):
    fig.savefig(os.path.join(OUT, name), dpi=170, facecolor=fig.get_facecolor(), bbox_inches="tight", pad_inches=0.25)
    plt.close(fig)
    print("wrote", name)


def box(ax, x, y, w, h, text="", fc=PANEL, ec=LINE, tc=FG, fs=11, weight="normal", r=0.02, mono=False, lw=1.4):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=fc, ec=ec, lw=lw))
    if text:
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color=tc, fontsize=fs, weight=weight,
                family=MONO if mono else "DejaVu Sans", linespacing=1.5)


def arrow(ax, p, q, color=MUT, style="-|>", lw=1.8, rad=0.0):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle=style, mutation_scale=16, color=color, lw=lw,
                                 connectionstyle=f"arc3,rad={rad}"))


# ---------------------------------------------------------------- banner
def banner():
    fig, ax = plt.subplots(figsize=(12, 3.2), facecolor=BG)
    ax.set_xlim(0, 12); ax.set_ylim(0, 3.2); ax.axis("off")
    for i in range(50):  # subtle radial glow
        ax.add_patch(Circle((2.0, 1.6), 1.55 - i * 0.03, fc=BLUE, alpha=0.008, lw=0))
    ax.add_patch(plt.Polygon([[1.1, 2.55], [2.0, 2.85], [2.9, 2.55], [2.9, 1.55], [2.0, 0.55], [1.1, 1.55]],
                             closed=True, fc="#0f2a4a", ec=BLUE, lw=3.2))
    ax.plot([1.55, 1.9, 2.5], [1.65, 1.3, 2.15], color=GREEN, lw=6, solid_capstyle="round", solid_joinstyle="round")
    ax.text(3.35, 1.85, "MCPGuard", fontsize=46, weight="bold", color=FG, va="center")
    ax.text(3.4, 1.05, "A zero-dependency security proxy that stands between AI agents and their MCP tools",
            fontsize=13.5, color=MUT, va="center")
    x = 3.4
    for t, c in [("tool poisoning", RED), ("rug pulls", YEL), ("prompt injection", PURPLE),
                 ("lethal trifecta", BLUE), ("tamper-evident audit log", GREEN)]:
        w = 0.35 + 0.075 * len(t)
        box(ax, x, 0.38, w, 0.34, t, fc="none", ec=c, tc=c, fs=9, r=0.17, lw=1.4)
        x += w + 0.14
    save(fig, "banner.png")


# ---------------------------------------------------------------- architecture
def architecture():
    fig, ax = plt.subplots(figsize=(12, 6.2), facecolor=BG)
    ax.set_xlim(0, 12); ax.set_ylim(0, 6.2); ax.axis("off")
    box(ax, 0.2, 2.2, 2.0, 1.8, "AI agent\n(MCP client)\n\nClaude, IDEs,\ncustom agents", fs=11, ec=BLUE)
    box(ax, 9.8, 2.2, 2.0, 1.8, "MCP server(s)\n\nfiles, web, mail,\ndatabases ...", fs=11, ec=RED)
    box(ax, 3.0, 0.45, 6.0, 5.35, "", fc="#0f1722", ec=BLUE, lw=2.2, r=0.08)
    ax.text(6.0, 5.45, "MCPGuard  (stdio proxy)", ha="center", fontsize=14, weight="bold", color=BLUE)
    ax.text(6.0, 5.05, "scans what the model reads, polices what it does", ha="center", fontsize=10, color=MUT)
    box(ax, 3.25, 3.45, 5.5, 1.35, "", fc=PANEL, ec=YEL)
    ax.text(6.0, 4.58, "ANALYZER   noisy-OR risk score from independent layers", ha="center", fontsize=9, weight="bold", color=YEL)
    left = ["1 rules   regex, Unicode", "2 intent  DATA+MOVE+SINK"]
    right = ["3 drift   undeclared caps", "4 judge   optional LLM"]
    for i, (l, r_) in enumerate(zip(left, right)):
        ax.text(3.4, 4.2 - i * 0.34, l, fontsize=8.2, family=MONO, color=FG)
        ax.text(6.0, 4.2 - i * 0.34, r_, fontsize=8.2, family=MONO, color=FG)
    ax.text(6.0, 3.6, "findings are de-duplicated per rule, then combined", ha="center", fontsize=8, color=MUT)
    box(ax, 3.25, 1.75, 1.75, 1.5, "PINNING\ntrust on first\nuse: hash of each\ntool definition\n(rug pulls)", fs=8.6, ec=YEL)
    box(ax, 5.12, 1.75, 1.75, 1.5, "POLICY\npath sandbox,\ndomain allowlist,\nsecret check\non arguments", fs=8.6, ec=GREEN)
    box(ax, 7.0, 1.75, 1.75, 1.5, "TRIFECTA GUARD\nprivate data +\nuntrusted input\n+ outbound call\n= blocked", fs=8.6, ec=RED)
    box(ax, 3.25, 0.65, 5.5, 0.85, "AUDIT LOG   hash-chained JSONL -> verify-log -> HTML report", fs=8.8, ec=PURPLE, mono=False)
    arrow(ax, (2.25, 3.35), (2.95, 3.35), BLUE); arrow(ax, (2.95, 2.85), (2.25, 2.85), GREEN)
    arrow(ax, (9.05, 3.35), (9.75, 3.35), BLUE); arrow(ax, (9.75, 2.85), (9.05, 2.85), RED)
    ax.text(2.6, 3.65, "tools/call", ha="center", fontsize=8.5, color=MUT)
    ax.text(2.6, 2.4, "safe results", ha="center", fontsize=8.5, color=MUT)
    ax.text(9.45, 3.65, "forwarded", ha="center", fontsize=8.5, color=MUT)
    ax.text(9.4, 2.4, "tools/list,\nresults", ha="center", fontsize=8.5, color=MUT)
    save(fig, "architecture.png")


# ---------------------------------------------------------------- trifecta
def trifecta():
    fig, ax = plt.subplots(figsize=(8.2, 5.2), facecolor=BG)
    ax.set_xlim(0, 8.2); ax.set_ylim(0, 5.2); ax.axis("off"); ax.set_aspect("equal")
    for (x, y, c, lab) in [(3.1, 3.2, BLUE, "PRIVATE DATA\nread_file, secrets"), (5.1, 3.2, YEL, "UNTRUSTED CONTENT\nweb pages, e-mail"),
                           (4.1, 1.75, PURPLE, "OUTBOUND CHANNEL\nsend_email, http_post")]:
        ax.add_patch(Circle((x, y), 1.35, fc=c, alpha=0.18, ec=c, lw=2.2))
    ax.text(2.15, 4.35, "PRIVATE DATA\nread_file, secrets", ha="center", fontsize=10.5, color=BLUE, weight="bold")
    ax.text(6.05, 4.35, "UNTRUSTED CONTENT\nweb pages, e-mail", ha="center", fontsize=10.5, color=YEL, weight="bold")
    ax.text(4.1, 0.28, "OUTBOUND CHANNEL\nsend_email, http_post", ha="center", fontsize=10.5, color=PURPLE, weight="bold")
    ax.text(4.1, 2.75, "BLOCKED", ha="center", fontsize=15, color=RED, weight="bold")
    ax.text(4.1, 2.38, "when the third\nleg is requested", ha="center", fontsize=8.5, color=FG)
    save(fig, "trifecta.png")


# ---------------------------------------------------------------- benchmark charts
def charts():
    r = benchmark.run()
    names = ["naive keyword baseline", "rules", "rules+intent", "rules+intent+drift"]
    labels = ["Keyword\nbaseline", "Layer 1\nrules", "+ Layer 2\nintent", "+ Layer 3\ndrift"]
    fig, ax = plt.subplots(figsize=(9, 4.6), facecolor=BG)
    ax.set_facecolor(BG)
    xs = range(len(names))
    for off, split, col in [(-0.19, "dev", "#3b82c4"), (0.19, "test", GREEN)]:
        vals = [r["configs"][n][split]["f1"] for n in names]
        bars = ax.bar([x + off for x in xs], vals, 0.36, color=col, label=("dev  (rules were tuned on these)" if split == "dev" else "test (never used for tuning)"))
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.015, f"{v:.2f}", ha="center", fontsize=9.5, color=FG)
    ax.set_xticks(list(xs)); ax.set_xticklabels(labels, fontsize=10, color=FG)
    ax.set_ylim(0, 1.12); ax.set_ylabel("F1 score", color=FG)
    ax.set_title("Each detection layer adds measurable value, and the gap between dev and test is reported", fontsize=11.5, color=FG, pad=12)
    ax.tick_params(colors=MUT)
    for s in ax.spines.values(): s.set_color(LINE)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(facecolor=PANEL, edgecolor=LINE, labelcolor=FG, fontsize=9, loc="upper left")
    ax.grid(axis="y", color=LINE, alpha=0.5)
    ax.set_axisbelow(True)
    save(fig, "benchmark.png")

    fig, ax = plt.subplots(figsize=(8.5, 4.4), facecolor=BG)
    ax.set_facecolor(BG)
    th = [s["threshold"] for s in r["sweep"]]
    for key, col in [("precision", BLUE), ("recall", GREEN), ("f1", YEL)]:
        ax.plot(th, [s["test"][key] for s in r["sweep"]], color=col, lw=2.4, label=key, marker="o", ms=3.5)
    ax.axvline(0.70, color=RED, ls="--", lw=1.4); ax.text(0.71, 0.04, "default block\nthreshold 0.70", color=RED, fontsize=8.8)
    ax.set_xlabel("block threshold on risk score"); ax.set_ylabel("score (test split)"); ax.set_ylim(0, 1.05)
    ax.set_title("Threshold sweep on the held-out test split", fontsize=11.5, color=FG, pad=10)
    ax.tick_params(colors=MUT)
    for s in ax.spines.values(): s.set_color(LINE)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(facecolor=PANEL, edgecolor=LINE, labelcolor=FG, fontsize=9, loc="lower left")
    ax.grid(color=LINE, alpha=0.5); ax.set_axisbelow(True)
    save(fig, "threshold-sweep.png")


# ---------------------------------------------------------------- terminal screenshot of the real demo
def terminal():
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    out = subprocess.run([sys.executable, os.path.join(ROOT, "examples", "run_demo.py"), "--plain"],
                         capture_output=True, text=True, env=env, check=True).stdout.splitlines()
    out = [l for l in out if "HTML report:" not in l]
    lines = []
    for l in out:
        lines += textwrap.wrap(l, 104, subsequent_indent="         ") or [""]
    h = 0.235 * len(lines) + 0.9
    fig, ax = plt.subplots(figsize=(12, h), facecolor=BG)
    ax.set_xlim(0, 12); ax.set_ylim(0, h); ax.axis("off")
    box(ax, 0, 0, 12, h, "", fc="#0b0f14", ec=LINE, r=0.12)
    box(ax, 0, h - 0.5, 12, 0.5, "", fc="#1c2128", ec=LINE, r=0.12)
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]):
        ax.add_patch(Circle((0.35 + i * 0.3, h - 0.25), 0.09, fc=c, lw=0))
    ax.text(6, h - 0.26, "python examples/run_demo.py", ha="center", va="center", fontsize=9.5, color=MUT, family=MONO)
    y = h - 0.85
    prev = FG
    for l in lines:
        col = prev if l.startswith("         ") else FG
        if l.startswith("[BLOCK]"): col = RED
        elif l.startswith("[WARN"): col = YEL
        elif l.startswith("[ OK"): col = GREEN
        elif l[:2].strip().rstrip(".").isdigit(): col = "#79c0ff"
        elif l.startswith("MCPGuard demo"): col = BLUE
        prev = col
        ax.text(0.3, y, l, fontsize=8.7, family=MONO, color=col, va="center")
        y -= 0.235
    save(fig, "demo-terminal.png")


if __name__ == "__main__":
    banner(); architecture(); trifecta(); charts(); terminal()
