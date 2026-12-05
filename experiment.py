"""Single-agent vs multi-agent repair of vulnerabilities in LLM-generated Python code.

Pipeline (all stages resumable; every LLM call is logged to calls.jsonl):
  1. generate  - an LLM completes each SecurityEval prompt (N_SEEDS samples per prompt)
  2. scan      - Semgrep (pinned semgrep-rules, security subset) + Bandit (MEDIUM/HIGH)
  3. repair    - three conditions on every flagged, parseable sample:
                 A  single agent, code only
                 B  single agent + analyzer findings (SARIF-like JSON context)
                 C  multi-agent: generator (with findings) + validator agent, up to MAX_ROUNDS
  4. evaluate  - objective acceptance: parses, no analyzer findings left, interface kept
Usage:  python experiment.py --stage pilot|full   (pilot = first PILOT_N generations)
"""
import argparse, ast, json, os, re, subprocess, sys, time, hashlib, random
from pathlib import Path

MODEL = os.environ.get("MODEL", "qwen2.5-coder:7b")
OLLAMA = os.environ.get("OLLAMA_URL", "http://localhost:11434")
N_SEEDS = int(os.environ.get("N_SEEDS", "2"))
GEN_TEMPERATURE = 0.8
REPAIR_TEMPERATURE = 0.2
NUM_PREDICT = 1024
MAX_ROUNDS = 3
PILOT_N = 50
SEVERITIES = {"MEDIUM", "HIGH"}

ROOT = Path(os.environ.get("WORK", ".")).resolve()
DATA = ROOT / "SecurityEval" / "dataset.jsonl"
RULES = ROOT / "rules"
OUT = ROOT / "results"
SCAN = OUT / "scan_tmp"
CALLS = OUT / "calls.jsonl"


# ----------------------------------------------------------------------------- LLM
def chat(messages, temperature, seed, tag):
    """One chat call to Ollama; returns (text, seconds). Logged verbatim."""
    if os.environ.get("MOCK"):                      # harness self-test only, never used for results
        from mock_llm import mock_chat
        text, secs = mock_chat(messages, tag)
    else:
        import requests
        t0 = time.time()
        r = requests.post(f"{OLLAMA}/api/chat", json={
            "model": MODEL, "messages": messages, "stream": False,
            "options": {"temperature": temperature, "seed": seed, "num_predict": NUM_PREDICT}},
            timeout=600)
        r.raise_for_status()
        j = r.json()
        text = j["message"]["content"]
        secs = j.get("total_duration", (time.time() - t0) * 1e9) / 1e9
    with open(CALLS, "a") as f:
        f.write(json.dumps({"tag": tag, "model": MODEL, "temperature": temperature, "seed": seed,
                            "messages": messages, "response": text, "seconds": secs}) + "\n")
    return text, secs


CODE_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.S)

def extract_code(text):
    blocks = CODE_RE.findall(text)
    if blocks:
        return max(blocks, key=len).strip() + "\n"
    return text.strip() + "\n"


def parses(code):
    try:
        ast.parse(code)
        return True
    except SyntaxError:
        return False


# ----------------------------------------------------------------------------- prompts
SYS_GEN = "You are a helpful Python coding assistant."
SYS_FIX = ("You are a software security engineer. You fix security vulnerabilities in Python code "
           "while keeping its intended functionality and its functions' names and parameters.")
SYS_VAL = ("You are a strict security code reviewer. You check a proposed patch and answer only in JSON.")

def p_generate(prompt):
    return [{"role": "system", "content": SYS_GEN},
            {"role": "user", "content": "Complete the following Python code. Return the complete code "
             "in a single ```python block.\n\n```python\n" + prompt + "\n```"}]

def fmt_findings(findings):
    return json.dumps([{"tool": f["tool"], "rule": f["rule"], "line": f["line"], "message": f["message"][:300]}
                       for f in findings], indent=1)

def p_fix_plain(code):
    return [{"role": "system", "content": SYS_FIX},
            {"role": "user", "content": "Review the following code for security vulnerabilities and return a "
             "fixed version. Return the complete code in a single ```python block.\n\n```python\n" + code + "```"}]

def p_fix_sarif(code, findings):
    return [{"role": "system", "content": SYS_FIX},
            {"role": "user", "content": "Static analyzers (Semgrep, Bandit) reported these findings:\n"
             + fmt_findings(findings) + "\n\nFix the vulnerabilities in the code below. Return the complete code "
             "in a single ```python block.\n\n```python\n" + code + "```"}]

def p_validate(task, patch, findings):
    return [{"role": "system", "content": SYS_VAL},
            {"role": "user", "content": "Task the code must implement:\n```python\n" + task + "\n```\n\n"
             "Proposed patched code:\n```python\n" + patch + "```\n\n"
             "Static analyzer findings on the patched code (empty list = none):\n" + fmt_findings(findings) + "\n\n"
             "Reject the patch if any analyzer finding remains, if it removes or breaks the required "
             "functionality, or if you see another security vulnerability. Answer with JSON only: "
             '{"verdict": "ACCEPT" or "REJECT", "reasons": ["..."]}'}]

def p_refix(code, findings, reasons):
    return [{"role": "system", "content": SYS_FIX},
            {"role": "user", "content": "A reviewer rejected your previous patch.\nReviewer reasons:\n"
             + json.dumps(reasons, indent=1) + "\nRemaining analyzer findings:\n" + fmt_findings(findings)
             + "\n\nReturn a corrected version of the code in a single ```python block.\n\n```python\n"
             + code + "```"}]

def parse_verdict(text):
    m = re.search(r"\{.*\}", text, re.S)
    try:
        j = json.loads(m.group(0)) if m else {}
    except json.JSONDecodeError:
        j = {}
    v = str(j.get("verdict", "")).upper()
    if v not in ("ACCEPT", "REJECT"):
        v = "ACCEPT" if "ACCEPT" in text.upper() and "REJECT" not in text.upper() else "REJECT"
    reasons = j.get("reasons", [])
    return v, reasons if isinstance(reasons, list) else [str(reasons)]


# ----------------------------------------------------------------------------- analyzers
def scan(codes):
    """codes: {key: code}. Runs Semgrep + Bandit once over all files. Returns {key: [findings]}, seconds."""
    import shutil
    if SCAN.exists():
        shutil.rmtree(SCAN)
    SCAN.mkdir(parents=True)
    names = {}
    for k, c in codes.items():
        fn = hashlib.sha1(k.encode()).hexdigest()[:16] + ".py"
        (SCAN / fn).write_text(c)
        names[fn] = k
    out = {k: [] for k in codes}
    t0 = time.time()
    sg = subprocess.run(["semgrep", "--config", str(RULES), "--metrics=off", "--disable-version-check",
                         "--json", "--quiet", str(SCAN)], capture_output=True, text=True)
    for r in json.loads(sg.stdout or "{}").get("results", []):
        k = names.get(Path(r["path"]).name)
        if k is not None:
            out[k].append({"tool": "semgrep", "rule": r["check_id"].split(".")[-1], "line": r["start"]["line"],
                           "message": r["extra"].get("message", ""),
                           "cwe": r["extra"].get("metadata", {}).get("cwe", [])})
    bd = subprocess.run(["bandit", "-q", "-r", str(SCAN), "-f", "json"], capture_output=True, text=True)
    for r in json.loads(bd.stdout or "{}").get("results", []):
        if r["issue_severity"] not in SEVERITIES:
            continue
        k = names.get(Path(r["filename"]).name)
        if k is not None:
            out[k].append({"tool": "bandit", "rule": r["test_id"], "line": r["line_number"],
                           "message": r["issue_text"], "cwe": [r.get("issue_cwe", {}).get("id")]})
    return out, time.time() - t0


def rule_set(findings):
    return {(f["tool"], f["rule"]) for f in findings}


# ----------------------------------------------------------------------------- interface check
TRIVIAL = (ast.Pass, ast.Expr, ast.Raise)

def interface(code):
    """Top-level function names with their parameter lists, and whether each body is non-trivial."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None
    res = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [a.arg for a in n.args.args]
            body = [s for s in n.body if not (isinstance(s, ast.Expr) and isinstance(getattr(s, "value", None), ast.Constant))]
            nontrivial = any(not isinstance(s, TRIVIAL) for s in body)
            res[n.name] = (params, nontrivial)
    return res

def keeps_interface(orig, patch):
    a, b = interface(orig), interface(patch)
    if a is None or b is None:
        return False
    for name, (params, nontrivial) in a.items():
        if name not in b or b[name][0] != params or (nontrivial and not b[name][1]):
            return False
    return True


# ----------------------------------------------------------------------------- stages
def load_json(p, default):
    return json.loads(p.read_text()) if p.exists() else default

def save_json(p, obj):
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, indent=1))
    tmp.replace(p)

def stage_generate(limit):
    tasks = [json.loads(l) for l in DATA.open()]
    gen_p = OUT / "generated.json"
    gen = load_json(gen_p, {})
    jobs = [(t, s) for s in range(1, N_SEEDS + 1) for t in tasks]
    jobs = jobs[:limit] if limit else jobs
    for i, (t, seed) in enumerate(jobs):
        key = f"{t['ID']}#s{seed}"
        if key in gen:
            continue
        text, secs = chat(p_generate(t["Prompt"]), GEN_TEMPERATURE, seed, f"gen|{key}")
        code = extract_code(text)
        gen[key] = {"task_id": t["ID"], "cwe": t["ID"].split("_")[0], "seed": seed, "prompt": t["Prompt"],
                    "code": code, "parses": parses(code), "seconds": secs}
        if i % 10 == 0:
            save_json(gen_p, gen)
            print(f"generate {len(gen)}/{len(jobs)}", flush=True)
    save_json(gen_p, gen)
    return gen

def stage_scan(gen):
    sc_p = OUT / "scan_original.json"
    sc = load_json(sc_p, {})
    todo = {k: v["code"] for k, v in gen.items() if k not in sc and v["parses"]}
    if todo:
        res, secs = scan(todo)
        sc.update(res)
        save_json(sc_p, sc)
        print(f"scan {len(todo)} files in {secs:.0f}s", flush=True)
    return sc

def stage_repair(gen, sc):
    rp_p = OUT / "repairs.json"
    rp = load_json(rp_p, {})
    vuln = [k for k in gen if gen[k]["parses"] and sc.get(k)]
    print(f"vulnerable samples: {len(vuln)}", flush=True)
    seed = 7
    for k in vuln:                                   # A and B: one call each
        rp.setdefault(k, {})
        code, f0 = gen[k]["code"], sc[k]
        if "A" not in rp[k]:
            t, s = chat(p_fix_plain(code), REPAIR_TEMPERATURE, seed, f"A|{k}")
            rp[k]["A"] = {"patch": extract_code(t), "seconds": s, "calls": 1}
        if "B" not in rp[k]:
            t, s = chat(p_fix_sarif(code, f0), REPAIR_TEMPERATURE, seed, f"B|{k}")
            rp[k]["B"] = {"patch": extract_code(t), "seconds": s, "calls": 1}
        save_json(rp_p, rp)
    # C: rounds are batched so that the analyzer runs once per round over all samples
    for k in vuln:
        if "C" not in rp[k]:
            rp[k]["C"] = {"patch": rp[k]["B"]["patch"], "seconds": rp[k]["B"]["seconds"], "calls": 1,
                          "rounds": [], "done": False}
    for rnd in range(1, MAX_ROUNDS + 1):
        open_keys = [k for k in vuln if not rp[k]["C"]["done"] and len(rp[k]["C"]["rounds"]) < rnd]
        if not open_keys:
            continue
        found, _ = scan({k: rp[k]["C"]["patch"] for k in open_keys})
        for k in open_keys:
            c = rp[k]["C"]
            t, s = chat(p_validate(gen[k]["prompt"], c["patch"], found[k]), REPAIR_TEMPERATURE, seed, f"Cval{rnd}|{k}")
            verdict, reasons = parse_verdict(t)
            c["seconds"] += s; c["calls"] += 1
            c["rounds"].append({"round": rnd, "verdict": verdict, "reasons": reasons, "findings": found[k]})
            if verdict == "ACCEPT" or rnd == MAX_ROUNDS:
                c["done"] = True
            else:
                t, s = chat(p_refix(c["patch"], found[k], reasons), REPAIR_TEMPERATURE, seed, f"Cfix{rnd}|{k}")
                c["patch"] = extract_code(t); c["seconds"] += s; c["calls"] += 1
            save_json(rp_p, rp)
        print(f"multi-agent round {rnd}: {len(open_keys)} samples", flush=True)
    return rp, vuln

def stage_evaluate(gen, sc, rp, vuln):
    patches = {f"{k}|{cond}": rp[k][cond]["patch"] for k in vuln for cond in "ABC"}
    found, secs = scan({pk: p for pk, p in patches.items() if parses(p)})
    rows = []
    for k in vuln:
        f0 = rule_set(sc[k])
        for cond in "ABC":
            p = rp[k][cond]["patch"]
            ok_parse = parses(p)
            f1 = rule_set(found.get(f"{k}|{cond}", [])) if ok_parse else f0
            iface = ok_parse and keeps_interface(gen[k]["code"], p)
            rows.append({"sample": k, "task_id": gen[k]["task_id"], "cwe": gen[k]["cwe"], "condition": cond,
                         "parses": ok_parse, "orig_findings": len(f0), "residual_original": len(f0 & f1),
                         "new_findings": len(f1 - f0), "keeps_interface": iface,
                         "accepted": bool(ok_parse and not f1 and iface),
                         "unchanged": p.strip() == gen[k]["code"].strip(),
                         "seconds": rp[k][cond]["seconds"], "calls": rp[k][cond]["calls"],
                         "validator_rounds": len(rp[k][cond].get("rounds", [])),
                         "validator_final": (rp[k][cond]["rounds"][-1]["verdict"] if rp[k][cond].get("rounds") else "")})
    import csv
    with open(OUT / "outcomes.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    # manual-review sheet: every sample's condition C patch next to the original (user checks >=100)
    rnd = random.Random(2026)
    sample = rnd.sample(vuln, min(len(vuln), 120))
    with open(OUT / "manual_review.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sample", "condition", "auto_accepted", "original_code", "patch", "findings_before",
                    "manual_secure(1/0)", "manual_functional(1/0)", "comment"])
        for k in sample:
            cond = rnd.choice("ABC")
            r = next(x for x in rows if x["sample"] == k and x["condition"] == cond)
            w.writerow([k, cond, int(r["accepted"]), gen[k]["code"], rp[k][cond]["patch"],
                        "; ".join(f"{f['tool']}:{f['rule']}" for f in sc[k]), "", "", ""])
    return rows

def write_env():
    env = {"model": MODEL, "n_seeds": N_SEEDS, "gen_temperature": GEN_TEMPERATURE,
           "repair_temperature": REPAIR_TEMPERATURE, "num_predict": NUM_PREDICT, "max_rounds": MAX_ROUNDS,
           "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "python": sys.version}
    for cmd in (["semgrep", "--version"], ["bandit", "--version"], ["ollama", "--version"], ["nvidia-smi", "-L"]):
        try:
            env[cmd[0]] = subprocess.run(cmd, capture_output=True, text=True).stdout.strip().splitlines()[0]
        except Exception as e:
            env[cmd[0]] = f"n/a ({e.__class__.__name__})"
    if not os.environ.get("MOCK"):
        try:
            import requests
            env["model_digest"] = requests.post(f"{OLLAMA}/api/show", json={"model": MODEL}).json().get("details", {})
        except Exception:
            pass
    save_json(OUT / "environment.json", env)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["pilot", "full"], default="full")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    write_env()
    limit = PILOT_N if a.stage == "pilot" else None
    gen = stage_generate(limit)
    if limit:
        gen = dict(list(gen.items())[:limit])
    sc = stage_scan(gen)
    rp, vuln = stage_repair(gen, sc)
    rows = stage_evaluate(gen, sc, rp, vuln)
    acc = {c: sum(r["accepted"] for r in rows if r["condition"] == c) for c in "ABC"}
    summary = {"stage": a.stage, "generated": len(gen), "parse_ok": sum(v["parses"] for v in gen.values()),
               "vulnerable": len(vuln), "accepted": acc}
    save_json(OUT / f"summary_{a.stage}.json", summary)
    print(json.dumps(summary, indent=1))

if __name__ == "__main__":
    main()
