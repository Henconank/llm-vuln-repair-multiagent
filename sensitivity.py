"""Post-hoc (exploratory, NOT pre-registered) sensitivity analysis.

Re-scans every patch with the pinned analyzers, checks that the automatic verdicts in
outcomes.csv are reproduced, and recomputes the main comparisons after excluding the
Flask debug-mode findings (semgrep debug-enabled / bandit B201), which come from the
`app.run(debug=True)` scaffold the model often adds rather than from the target CWE.

Usage: WORK=<dir with rules/> python sensitivity.py <results_dir>
"""
import csv, json, os, sys
from pathlib import Path
from scipy.stats import binomtest

sys.path.insert(0, str(Path(__file__).parent))
import experiment as E

R = Path(sys.argv[1] if len(sys.argv) > 1 else "results")
gen = json.loads((R / "generated.json").read_text())
rp = json.loads((R / "repairs.json").read_text())
sc = json.loads((R / "scan_original.json").read_text())
vuln = list(rp)
found, _ = E.scan({f"{k}|{c}": rp[k][c]["patch"] for k in vuln for c in "ABC"})

# 1) reproducibility of the automatic verdicts
out = list(csv.DictReader(open(R / "outcomes.csv")))
mism = 0
for r in out:
    k, c = r["sample"], r["condition"]
    p = rp[k][c]["patch"]
    acc = E.parses(p) and not E.rule_set(found[f"{k}|{c}"]) and E.keeps_interface(gen[k]["code"], p)
    mism += acc != (r["accepted"] == "True")

# 2) excluding debug-mode findings
EXCL = {("semgrep", "debug-enabled"), ("bandit", "B201")}
keep = [k for k in vuln if E.rule_set(sc[k]) - EXCL]
acc = {c: {} for c in "ABC"}; res = {c: {} for c in "ABC"}
for k in keep:
    f0 = E.rule_set(sc[k]) - EXCL
    for c in "ABC":
        p = rp[k][c]["patch"]; f1 = E.rule_set(found[f"{k}|{c}"]) - EXCL
        acc[c][k] = bool(E.parses(p) and not f1 and E.keeps_interface(gen[k]["code"], p))
        res[c][k] = bool(f0 & f1)

def mcnemar(x, y):
    b = sum(x[k] and not y[k] for k in keep); c = sum(y[k] and not x[k] for k in keep)
    return {"b": b, "c": c, "p": binomtest(b, b + c, 0.5).pvalue if b + c else 1.0}

debug_findings = sum(1 for k in vuln if E.rule_set(sc[k]) & EXCL)
result = {
    "verdicts_reproduced": len(out) - mism, "verdicts_total": len(out),
    "samples_with_debug_finding": debug_findings,
    "samples_debug_only": len(vuln) - len(keep),
    "n_samples": len(keep), "n_prompts": len({gen[k]["task_id"] for k in keep}),
    "accepted": {c: sum(acc[c].values()) for c in "ABC"},
    "residual": {c: sum(res[c].values()) for c in "ABC"},
    "C_vs_A": mcnemar(acc["C"], acc["A"]), "C_vs_B": mcnemar(acc["C"], acc["B"]),
    "B_vs_A": mcnemar(acc["B"], acc["A"]), "residual_A_vs_B": mcnemar(res["A"], res["B"]),
}
(R / "sensitivity.json").write_text(json.dumps(result, indent=1))
print(json.dumps(result, indent=1))
