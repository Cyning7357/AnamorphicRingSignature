# -*- coding: utf-8 -*-
"""Figure for the C kernel: cost against ring size, both settings, from JSON."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import NullFormatter, ScalarFormatter

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "prototype" / "results"
OUT = Path(__file__).resolve().parent / "plots"
OUT.mkdir(exist_ok=True)

plt.rcParams.update({"font.size": 8, "axes.labelsize": 8, "xtick.labelsize": 7,
                     "ytick.labelsize": 7, "legend.fontsize": 6.8})


def save(fig, name):
    fig.savefig(OUT / f"{name}.pdf", bbox_inches="tight", pad_inches=0.01)
    fig.savefig(OUT / f"{name}.png", dpi=400, bbox_inches="tight", pad_inches=0.01)
    plt.close(fig)


def series(tag):
    d = json.loads((RES / f"c_sign_wsl_{tag}.json").read_text(encoding="utf-8"))
    res = d["benchmark"]["results"]["fpe"]
    ns = sorted(int(k.split("=")[1]) for k in res)
    out = {}
    for op in ("sign", "verify", "extract"):
        out[op] = [res[f"n={n}"][op]["median_ms"] for n in ns]
    return ns, out


ns_a, a = series("k3l4")
ns_b, b = series("k4l5")
BLUE, ORANGE = "#4c72b0", "#dd8452"

fig, (a1, a2) = plt.subplots(2, 1, figsize=(3.4, 4.0))

a1.plot(ns_a, a["sign"], "-o", color=BLUE, ms=3.5, label="setting A")
a1.plot(ns_b, b["sign"], "-o", color=ORANGE, ms=3.5, mfc="none", label="setting B")
a1.set_yscale("log")
a1.set_xscale("log", base=2)
a1.set_xticks(ns_a)
a1.set_xticklabels([str(n) for n in ns_a])
a1.set_yticks([0.3, 1, 3, 10])
a1.yaxis.set_major_formatter(ScalarFormatter())
a1.yaxis.set_minor_formatter(NullFormatter())
a1.set_xlabel("ring size $n$")
a1.set_ylabel("time (ms)")
a1.legend(loc="upper left", frameon=False, bbox_to_anchor=(0.12, 0.99))

a2.plot(ns_a, a["verify"], "--s", color=BLUE, ms=3, mfc="none")
a2.plot(ns_a, a["extract"], ":^", color=BLUE, ms=3, mfc="none")
a2.plot(ns_b, b["verify"], "--s", color=ORANGE, ms=3, mfc="none")
a2.plot(ns_b, b["extract"], ":^", color=ORANGE, ms=3, mfc="none")
a2.set_yscale("log")
a2.set_xscale("log", base=2)
a2.set_xticks(ns_a)
a2.set_xticklabels([str(n) for n in ns_a])
a2.set_yticks([0.1, 0.3, 1, 3])
a2.yaxis.set_major_formatter(ScalarFormatter())
a2.yaxis.set_minor_formatter(NullFormatter())
a2.set_xlabel("ring size $n$")
a2.set_ylabel("time (ms)")

a1.set_title("(a) signing", loc="left", fontsize=7.6)
a1.legend(loc="lower right", frameon=False, fontsize=6.8, handlelength=1.2,
          labelspacing=0.25, borderpad=0.2)
handles_b = [Line2D([], [], color="0.35", marker="s", ls="--", mfc="none", label="verify"),
             Line2D([], [], color="0.35", marker="^", ls=":", mfc="none", label="extract")]
a2.set_title("(b) verification and extraction", loc="left", fontsize=7.6)
a2.legend(handles=handles_b, loc="lower right", frameon=False, fontsize=6.8,
          handlelength=1.6, labelspacing=0.25, borderpad=0.2)
fig.tight_layout()
save(fig, "fig-c")
print("wrote fig-c")
