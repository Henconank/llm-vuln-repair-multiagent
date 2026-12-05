"""Figures for the manuscript. Usage: python figures.py <results_dir> <out_dir>"""
import json, sys
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import FancyBboxPatch
from statsmodels.stats.proportion import proportion_confint

R, O = Path(sys.argv[1]), Path(sys.argv[2]); O.mkdir(exist_ok=True)
COL = {"A": "#257de0", "B": "#f47230", "C": "#00b894"}
TXT, GRID = "#333333", "#dddddd"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": GRID,
                     "axes.labelcolor": TXT, "xtick.color": TXT, "ytick.color": TXT})
LBL = {"A": "A: single agent", "B": "B: single + analyzer", "C": "C: generator + validator"}

# ---- Figure 1: pipeline
fig, ax = plt.subplots(figsize=(7.2, 2.5)); ax.set_xlim(0, 100); ax.set_ylim(0, 36); ax.axis("off")
def box(x, y, w, h, t, fc="#f4f6f8"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2", fc=fc, ec="#999999", lw=0.8))
    ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=6.8, color=TXT)
def arr(x1, y1, x2, y2):
    ax.annotate("", (x2, y2), (x1, y1), arrowprops=dict(arrowstyle="-|>", color="#777777", lw=0.8))
box(0.5, 14, 12, 8, "SecurityEval\n121 prompts")
box(16, 14, 15, 8, "Generation\nqwen2.5-coder:7b\n2 seeds: 242")
box(34, 14, 15.5, 8, "Semgrep+Bandit:\n105 vulnerable")
box(53, 27, 25, 7, "A: code only (1 call)", "#e3effc")
box(53, 15.5, 25, 7, "B: code + findings (1 call)", "#fde9df")
box(53, 1, 25, 10, "C: B, then validator\nand re-fix (up to 3 rounds)", "#d9f4ee")
box(82, 14, 17, 8, "Objective check:\nparses, no findings,\ninterface kept")
arr(13.3, 18, 15.2, 18); arr(31.8, 18, 33.2, 18)
for y in (30.5, 19, 6): arr(50.3, 18, 52.2, y); arr(78.8, y, 81.2, 18)
fig.savefig(O / "fig1_pipeline.png", dpi=300, bbox_inches="tight"); plt.close(fig)

# ---- Figure 2: acceptance (full and sensitivity) + time
an = json.loads((R / "analysis.json").read_text()); se = json.loads((R / "sensitivity.json").read_text())
o = pd.read_csv(R / "outcomes.csv")
fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 3.2), gridspec_kw={"width_ratios": [1.3, 1]})
sets = [("All vulnerable\nsamples (n=105)", {c: o[(o.condition == c)].accepted.sum() for c in "ABC"}, 105),
        ("Excluding Flask\ndebug findings (n=85)", se["accepted"], se["n_samples"])]
w = 0.26
for i, (name, acc, n) in enumerate(sets):
    for j, c in enumerate("ABC"):
        k = int(acc[c]); p = k / n; lo, hi = proportion_confint(k, n, method="wilson")
        x = i + (j - 1) * (w + 0.02)
        a1.bar(x, p * 100, w, color=COL[c], label=LBL[c] if i == 0 else None, zorder=2)
        a1.errorbar(x, p * 100, yerr=[[100 * (p - lo)], [100 * (hi - p)]], color="#555555", lw=0.8, capsize=2, zorder=3)
        a1.text(x, hi * 100 + 2, f"{p*100:.0f}%", ha="center", fontsize=7, color=TXT)
a1.set_xticks([0, 1]); a1.set_xticklabels([s[0] for s in sets], fontsize=7.5)
a1.set_ylim(0, 100); a1.set_ylabel("Patch acceptance rate, %"); a1.grid(axis="y", color=GRID, lw=0.5, zorder=0)
a1.spines[["top", "right"]].set_visible(False); a1.set_title("(a) Acceptance with 95% Wilson CI", fontsize=8.5, color=TXT)
fig.legend(*a1.get_legend_handles_labels(), fontsize=7, frameon=False, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.04))
data = [o[o.condition == c].seconds.values for c in "ABC"]
bp = a2.boxplot(data, widths=0.5, patch_artist=True, showfliers=True,
                medianprops=dict(color=TXT, lw=1.2), flierprops=dict(marker="o", ms=3, mfc="none", mec="#888888"))
for patch, c in zip(bp["boxes"], "ABC"): patch.set(facecolor=COL[c], alpha=0.85, edgecolor="#555555", lw=0.6)
a2.set_xticks([1, 2, 3]); a2.set_xticklabels(["A", "B", "C"]); a2.set_ylabel("LLM time per sample, s")
a2.grid(axis="y", color=GRID, lw=0.5); a2.spines[["top", "right"]].set_visible(False)
a2.set_title("(b) LLM time per sample (Tesla T4)", fontsize=8.5, color=TXT)
for i, c in enumerate("ABC"): a2.text(i + 1.3, an["median_seconds"][c], f"{an['median_seconds'][c]:.1f}", fontsize=7, va="center", color=TXT)
fig.tight_layout(rect=(0, 0.06, 1, 1)); fig.savefig(O / "fig2_results.png", dpi=300, bbox_inches="tight"); plt.close(fig)
print("ok")
