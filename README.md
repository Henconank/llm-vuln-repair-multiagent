# Multi-agent repair of vulnerabilities in LLM-generated code

Code and data for the paper *"Automated Repair of Vulnerabilities in LLM-Generated Code with
Multi-Agent Verification and Patch Synthesis"* (M. Aikimbayev, IITU, 2026).

**Question.** Does a generator + validator pair of LLM agents fix more static-analysis findings
than a single agent, and how much of the gain comes from giving the model the analyzer report?

| Condition | What the model gets | Accepted patches (n = 105) |
| --- | --- | --- |
| A: single agent | the code only | 15 (14.3%) |
| B: single agent + report | code + Semgrep/Bandit findings | 64 (61.0%) |
| C: generator + validator | B's patch, then LLM validator and re-fix, up to 3 rounds | 76 (72.4%) |

A patch is **accepted** if it parses, has no Semgrep/Bandit findings left and keeps the function
interface. Full statistics: `results/analysis.json` (pre-registered H1-H3) and
`results/sensitivity.json` (exploratory).

**Manual review** of 105 patches (one random condition per vulnerable sample): only 46 (43.8%) were
both secure and working, and the automatic criterion agreed with the manual verdict in 57% of cases
(Cohen's kappa 0.14). Labels were pre-annotated by an AI assistant and confirmed by the author;
see `results/manual_review_completed.csv` and `results/manual_summary.json`.

## Reproduce

```bash
bash run_all.sh          # statistics + figures from the logged run (~30 s), checks they match
```

The LLM run itself (about 1-1.5 h on one Tesla T4): open `run_experiment.ipynb` in Kaggle
(Accelerator: GPU T4, Internet: on) or Google Colab (T4 GPU) and run all cells.

## Pinned versions

qwen2.5-coder:7b (Q4_K_M) via Ollama 0.40.21 · Semgrep 1.188.0 with semgrep-rules `a5ad171`
(Python security subset, 249 rule files) · Bandit 1.9.4 (MEDIUM/HIGH) · SecurityEval `6f4fb70` ·
generation seeds 1-2, temperature 0.8; repair temperature 0.2 · bootstrap seed 2026 · run date 2026-12-04.

## Files

| Path | Content |
| --- | --- |
| `experiment.py` | generation, scanning, three repair conditions, objective check (all prompts inside) |
| `analyze.py` | pre-registered tests: McNemar, cluster bootstrap, Wilcoxon, Holm |
| `sensitivity.py` | re-scan of all patches; analysis without Flask debug-mode findings |
| `figures.py` | Fig. 1-2 |
| `mock_llm.py` | test double used only with `MOCK=1` to check the pipeline; never used for results |
| `results/calls.jsonl` | every LLM call: prompt, response, seed, time |
| `results/outcomes.csv` | one row per vulnerable sample and condition |
| `results/manual_review.csv` | sample drawn for the manual check |
| `results/manual_review_completed.csv` | manual verdicts (secure / works) with reasons |
| `manual_review.py` | summary of the manual review and its agreement with the automatic criterion |

## Ethics

Defensive research only. Generated code was analyzed statically and never executed; no live
systems were touched. The dataset contains vulnerable code by design (dual-use); no exploits
are produced or published.

## License

Code: MIT (`LICENSE`). Data and figures: CC BY 4.0 (`results/LICENSE.md`).
