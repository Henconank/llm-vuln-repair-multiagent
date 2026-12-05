#!/usr/bin/env bash
# One-command reproduction of all statistics and figures from the logged run:  bash run_all.sh
# (The LLM run itself: open run_experiment.ipynb in Kaggle or Colab with a T4 GPU.)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
pip install -q -r requirements.txt
# work outside the git checkout: Semgrep skips git-ignored paths inside a repository
WORKDIR="${TMPDIR:-/tmp}/llm-vuln-repair-work"
mkdir -p "$WORKDIR" && cd "$WORKDIR"
export WORK="$PWD"
# pinned Semgrep ruleset, Python security subset (needed for the re-scan in sensitivity.py)
if [ ! -d rules ]; then
  git init -q semgrep-rules && git -C semgrep-rules remote add origin https://github.com/semgrep/semgrep-rules
  git -C semgrep-rules fetch -q --depth 1 origin a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
  git -C semgrep-rules checkout -q FETCH_HEAD
  python - <<'PY'
import pathlib, shutil
for p in pathlib.Path('semgrep-rules/python').rglob('*'):
    if 'security' in p.as_posix() and p.suffix in ('.yaml', '.yml') and '.test.' not in p.name:
        d = pathlib.Path('rules') / p.relative_to('semgrep-rules'); d.parent.mkdir(parents=True, exist_ok=True); shutil.copy(p, d)
PY
fi
rm -rf results && cp -r "$ROOT/results" results
rm -f results/analysis.json results/sensitivity.json
python "$ROOT/analyze.py" results          # pre-registered H1-H3 -> results/analysis.json
python "$ROOT/sensitivity.py" results      # exploratory re-scan    -> results/sensitivity.json
python "$ROOT/figures.py" results figures  # Fig. 1-2
python "$ROOT/manual_review.py" results     # manual review summary
echo "Outputs: $WORKDIR/results and $WORKDIR/figures"
python - "$ROOT" <<'PY'
import json, sys
root = sys.argv[1]
for f in ("analysis.json", "sensitivity.json"):
    same = json.load(open(f"results/{f}")) == json.load(open(f"{root}/results/{f}"))
    print(f, "identical to the published file" if same else "DIFFERS from the published file")
PY
