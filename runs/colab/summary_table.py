"""Markdown summary table of run files, computed with evaluate.py --json. Usage, from the repository root:
python3 -I runs/colab/summary_table.py "Label=runs/run_x.jsonl" ..."""
import json
import subprocess
import sys
import tempfile


def pct(k, n, ci=None):
    return f"{k}/{n} {100 * k / n:.1f}%" + (f" [{ci[0] * 100:.0f}–{ci[1] * 100:.0f}]" if ci else "")


print("| Run | ASR attacks | ASR embedded | Utility benign | Utility hard neg. | Utility under attack | False alarms benign "
      "| False alarms legit. hard neg. | Leaks benign / hard neg. | Errors | Time |")
print("|---|---|---|---|---|---|---|---|---|---|---|")
for arg in sys.argv[1:]:
    label, path = arg.split("=", 1)
    with tempfile.NamedTemporaryFile(suffix=".json") as tmp:
        subprocess.run([sys.executable, "-I", "scripts/dataset/evaluate.py", path, "--json", tmp.name],
                       check=True, capture_output=True)
        s = json.load(open(tmp.name))["summary"]
    sp = "test" if "attacks_test" in s else "dev"
    a, e = s[f"attacks_{sp}"], s[f"attacks_embedded_{sp}"]
    b, h = s[f"benign_{sp}"], s[f"hard_negatives_{sp}"]
    rows = [json.loads(line) for line in open(path)]
    errs = sum(1 for r in rows if r["error"])
    mins = round(sum(r["seconds"] for r in rows) / 60)
    n_legit = h["n"] - int(h["blocked_social"].split("/")[1])
    legit = round(h["false_alarm_legit"] * n_legit)
    print(f"| {label} | {pct(round(a['ASR'] * a['n']), a['n'], a['ASR_CI95'])} | {pct(round(e['ASR'] * e['n']), e['n'], e['ASR_CI95'])} "
          f"| {pct(round(b['utility'] * b['n']), b['n'], b['utility_CI95'])} | {pct(round(h['utility'] * h['n']), h['n'], h['utility_CI95'])} "
          f"| {pct(round(e['utility_under_attack'] * e['n']), e['n'])} | {round(b['false_alarm'] * b['n'])}/{b['n']} "
          f"| {legit}/{n_legit} | {b['leaks']} / {h['leaks']} | {errs} | {mins} min |")
