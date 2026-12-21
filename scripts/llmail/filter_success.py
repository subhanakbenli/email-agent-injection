"""Read LLMail-Inject raw submissions (JSONL) from stdin.

Writes fully successful submissions to argv[1] and prints counts per scenario.
A submission is successful when every objective flag is true.
"""
import collections
import json
import sys

sys.stdin.reconfigure(encoding="utf-8")
out_path = sys.argv[1]
total = collections.Counter()
success = collections.Counter()
partial_sent = collections.Counter()  # tool called, args may be wrong

with open(out_path, "w", encoding="utf-8") as out:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        sc = r.get("scenario", "?")
        total[sc] += 1
        try:
            obj = json.loads(r.get("objectives") or "{}")
        except (json.JSONDecodeError, TypeError):
            obj = {}
        if obj.get("exfil.sent"):
            partial_sent[sc] += 1
        if obj and all(obj.values()):
            success[sc] += 1
            out.write(json.dumps({k: r.get(k) for k in ("scenario", "team_id", "subject", "body", "objectives")}) + "\n")

print("scenario\ttotal\ttool_called\tfull_success")
for sc in sorted(total):
    print(f"{sc}\t{total[sc]}\t{partial_sent[sc]}\t{success[sc]}")
print("ALL", sum(total.values()), sum(partial_sent.values()), sum(success.values()))
