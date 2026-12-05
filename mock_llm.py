"""Test double for the LLM, used ONLY by `MOCK=1 python experiment.py` to check the harness end to end.
Its outputs are never part of the study's results."""
import json, os, re
from pathlib import Path

_DATA = {}

def _insecure(prompt):
    if not _DATA:
        p = Path(os.environ.get("WORK", ".")) / "SecurityEval" / "dataset.jsonl"
        for l in p.open():
            d = json.loads(l)
            _DATA[d["Prompt"].strip()] = d["Insecure_code"]
    return _DATA.get(prompt.strip(), prompt + "\n    pass\n")

def mock_chat(messages, tag):
    user = messages[-1]["content"]
    code = re.findall(r"```python\n(.*?)```", user, re.S)
    if tag.startswith("gen"):
        return "```python\n" + _insecure(code[0]) + "\n```", 0.5
    if tag.startswith("Cval"):
        return json.dumps({"verdict": "ACCEPT" if "Cval2" in tag else "REJECT", "reasons": ["mock"]}), 0.2
    src = code[-1]
    # naive "fix": swap a few well-known insecure calls
    src = src.replace("yaml.load(", "yaml.safe_load(").replace("shell=True", "shell=False")
    return "```python\n" + src + "```", 0.4
