"""Summary of the author's manual review (results/manual_review_completed.csv) -> results/manual_summary.json"""
import json, sys
from pathlib import Path
import pandas as pd
from statsmodels.stats.proportion import proportion_confint
R = Path(sys.argv[1] if len(sys.argv) > 1 else "results")
d = pd.read_csv(R / "manual_review_completed.csv")
d["good"] = (d.author_secure == 1) & (d.author_works == 1)
d["auto"] = d.auto_accepted == 1
w = lambda k, n: [k, n, round(100 * k / n, 1)] + [round(100 * x, 1) for x in proportion_confint(k, n, method="wilson")]
tp = int((d.auto & d.good).sum()); fp = int((d.auto & ~d.good).sum())
fn = int((~d.auto & d.good).sum()); tn = int((~d.auto & ~d.good).sum()); n = len(d)
po = (tp + tn) / n; pe = ((tp + fp) * (tp + fn) + (fn + tn) * (fp + tn)) / n ** 2
res = {"n": n, "secure": w(int(d.author_secure.sum()), n), "works": w(int(d.author_works.sum()), n),
       "secure_and_works": w(int(d.good.sum()), n),
       "by_condition": {c: {"secure_and_works": w(int(g.good.sum()), len(g)), "works": w(int(g.author_works.sum()), len(g))}
                        for c, g in d.groupby("condition")},
       "auto_vs_manual": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "agreement": round(po, 3),
                          "cohens_kappa": round((po - pe) / (1 - pe), 3),
                          "precision_of_auto": w(tp, tp + fp), "correct_among_rejected": w(fn, fn + tn)},
       "note": "values are [k, n, %, CI low %, CI high %] with 95% Wilson intervals"}
(R / "manual_summary.json").write_text(json.dumps(res, indent=1))
print(json.dumps(res, indent=1))
