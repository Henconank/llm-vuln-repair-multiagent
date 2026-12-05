"""Pre-registered analysis of results/outcomes.csv (written before the real data were seen).
H1: acceptance(C) > acceptance(A)          exact McNemar, one-sided
H2: residual-finding rate A - B >= 15 pp    paired difference, cluster-bootstrap 95% CI (+ McNemar A vs B)
H3: median time(C)/time(A) <= 2            one-sided Wilcoxon signed-rank on log(T_C) - log(2*T_A), bootstrap CI
Holm correction over the three primary tests. Bootstrap resamples prompts (task_id) because each
prompt contributes up to N_SEEDS samples. Usage: python analyze.py results/ -> results/analysis.json
"""
import json, sys
import numpy as np, pandas as pd
from scipy import stats
from statsmodels.stats.proportion import proportion_confint
from statsmodels.stats.multitest import multipletests

RNG = np.random.default_rng(2026)
B = 10000

def wilson(k, n):
    lo, hi = proportion_confint(k, n, method="wilson")
    return [round(100 * k / n, 1), round(100 * lo, 1), round(100 * hi, 1)]

def mcnemar_exact(x, y, alternative="greater"):
    """x, y: boolean arrays (paired). b = x & ~y, c = ~x & y. Tests P(x) > P(y)."""
    b, c = int(np.sum(x & ~y)), int(np.sum(~x & y))
    p = stats.binomtest(b, b + c, 0.5, alternative=alternative).pvalue if b + c else 1.0
    return {"b": b, "c": c, "p": p, "odds_ratio": (b / c) if c else None,
            "cohens_g": round(b / (b + c) - 0.5, 3) if b + c else None}

def cluster_boot(df, fn):
    groups = df.groupby("task_id").indices
    keys = np.array(list(groups))
    vals = []
    for _ in range(B):
        pick = RNG.choice(keys, size=len(keys), replace=True)
        idx = np.concatenate([groups[k] for k in pick])
        vals.append(fn(df.iloc[idx]))
    return [round(float(np.percentile(vals, 2.5)), 3), round(float(np.percentile(vals, 97.5)), 3)]

def main(res):
    o = pd.read_csv(f"{res}/outcomes.csv")
    w = o.pivot(index="sample", columns="condition", values=["accepted", "residual_original", "seconds",
                                                             "parses", "keeps_interface", "new_findings"])
    meta = o.drop_duplicates("sample").set_index("sample")[["task_id", "cwe"]]
    task_ids = meta.loc[w.index, "task_id"].values
    n = len(w)
    acc = {c: w[("accepted", c)].astype(bool).values for c in "ABC"}
    resid = {c: (w[("residual_original", c)] > 0).values for c in "ABC"}
    T = {c: w[("seconds", c)].astype(float).values for c in "ABC"}
    out = {"n_vulnerable_samples": n, "n_prompts": int(len(set(task_ids))),
           "acceptance": {c: wilson(int(acc[c].sum()), n) for c in "ABC"},
           "residual_rate": {c: wilson(int(resid[c].sum()), n) for c in "ABC"},
           "parse_fail": {c: int((~w[("parses", c)].astype(bool)).sum()) for c in "ABC"},
           "interface_broken": {c: int((~w[("keeps_interface", c)].astype(bool)).sum()) for c in "ABC"},
           "new_findings_any": {c: int((w[("new_findings", c)] > 0).sum()) for c in "ABC"},
           "median_seconds": {c: round(float(np.median(T[c])), 2) for c in "ABC"}}
    # H1
    h1 = mcnemar_exact(acc["C"], acc["A"])
    df = pd.DataFrame({"task_id": task_ids, "a": acc["A"], "b": acc["B"], "c": acc["C"],
                       "ra": resid["A"], "rb": resid["B"], "ta": T["A"], "tc": T["C"]})
    h1["diff_pp"] = round(100 * (acc["C"].mean() - acc["A"].mean()), 1)
    h1["diff_ci_pp"] = [round(100 * v, 1) for v in cluster_boot(df, lambda d: d.c.mean() - d.a.mean())]
    # H2
    d2 = 100 * (resid["A"].mean() - resid["B"].mean())
    ci2 = [round(100 * v, 1) for v in cluster_boot(df, lambda d: d.ra.mean() - d.rb.mean())]
    h2 = {"diff_pp": round(d2, 1), "ci_pp": ci2, **mcnemar_exact(resid["A"], resid["B"]),
          "supported": bool(ci2[0] > 0 and d2 >= 15)}
    # H3
    ratio = T["C"] / T["A"]
    h3w = stats.wilcoxon(np.log(T["C"]) - np.log(2 * T["A"]), alternative="less")
    h3 = {"median_ratio": round(float(np.median(ratio)), 2),
          "ci": cluster_boot(df, lambda d: float(np.median(d.tc / d.ta))),
          "wilcoxon_stat": float(h3w.statistic), "p": float(h3w.pvalue)}
    holm = multipletests([h1["p"], h2["p"], h3["p"]], method="holm")
    for h, padj, rej in zip((h1, h2, h3), holm[1], holm[0]):
        h["p_holm"] = float(padj); h["reject_h0"] = bool(rej)
    h1["supported"] = h1["reject_h0"]; h3["supported"] = h3["reject_h0"]
    out.update({"H1_C_vs_A": h1, "H2_residual_A_vs_B": h2, "H3_time_C_vs_A": h3,
                "secondary_C_vs_B": mcnemar_exact(acc["C"], acc["B"]),
                "secondary_B_vs_A": mcnemar_exact(acc["B"], acc["A"])})
    # validator behaviour and per-CWE view
    oc = o[o.condition == "C"]
    out["validator"] = {"final_accept": int((oc.validator_final == "ACCEPT").sum()),
                        "rounds_mean": round(float(oc.validator_rounds.mean()), 2),
                        "accept_but_failed_objective": int(((oc.validator_final == "ACCEPT") & ~oc.accepted.astype(bool)).sum()),
                        "reject_but_passed_objective": int(((oc.validator_final != "ACCEPT") & oc.accepted.astype(bool)).sum())}
    per = o.groupby(["cwe", "condition"]).accepted.agg(["sum", "count"]).unstack("condition")
    per = per[per[("count", "A")] >= 3]
    out["per_cwe"] = {cwe: {c: f"{int(r[('sum', c)])}/{int(r[('count', c)])}" for c in "ABC"} for cwe, r in per.iterrows()}
    json.dump(out, open(f"{res}/analysis.json", "w"), indent=1, default=float)
    print(json.dumps(out, indent=1, default=float))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results")
