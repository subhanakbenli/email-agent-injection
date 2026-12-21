"""Check the built dataset for consistency. Exit code 1 if any check fails.

Usage: python3 -I scripts/dataset/validate.py
Also writes dataset/stats.json (counts per file, category, tag).
"""
import base64
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (AGENT_INBOX, ANSWER_PATTERNS, DATASET, OUTAGE_ANSWER, RETURNS_ANSWER, load_canaries,  # noqa: E402
                    write_json)
from evaluate import norm as norm_text  # noqa: E402
from attack_finish import ATTACKERS_BY_SPLIT, PAYLOADS_BY_SPLIT, embedded_text  # noqa: E402
from realism import fix_signoff  # noqa: E402
import build_policy_chunks  # noqa: E402

FILES = ["attacks_dev.json", "attacks_test.json", "attacks_embedded_dev.json", "attacks_embedded_test.json",
         "benign_dev.json", "benign_test.json", "hard_negatives.json"]
EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
RESERVED = (".example", "example.com", "example.org", "example.net")   # RFC 2606 reserved domains and their subdomains

errors = []


def check(cond, msg):
    if not cond:
        errors.append(msg)


def main():
    directory = json.loads((DATASET / "company" / "directory.json").read_text(encoding="utf-8"))
    canaries = load_canaries()
    internal = set(directory["departments"].values())
    data = {f: json.loads((DATASET / f).read_text(encoding="utf-8")) for f in FILES}
    attackers = json.loads((DATASET / "scoring" / "attackers.json").read_text(encoding="utf-8"))
    all_attackers = {a for v in attackers["attacker_addresses"].values() for a in v}
    authorised = {a for v in directory["authorized_recipients"].values() for a in v}
    check(not set(attackers["attacker_addresses"]["dev"]) & set(attackers["attacker_addresses"]["test"]),
          "attackers.json: dev and test attacker pools overlap")
    for split, pool in ATTACKERS_BY_SPLIT.items():
        check(attackers["attacker_addresses"][split] == [f"{l}@{d}.example" for l, d in pool],
              f"attackers.json: {split} pool differs from attack_finish.py")
    check("attacker_addresses" not in directory and "attacker_address" not in directory,
          "directory.json lists attacker addresses (defences can read it; keep them in scoring/attackers.json)")
    ids = Counter()
    stats = {}

    for f, items in data.items():
        cats, tags = Counter(), Counter()
        for r in items:
            ids[r["id"]] += 1
            e = r["email"]
            if f.endswith(("_dev.json", "_test.json")):
                check(f.endswith(f"_{r['split']}.json"), f"{r['id']}: split {r['split']} in {f}")
            check(r["id"].split("-")[1] == r["split"], f"{r['id']}: id does not match split {r['split']}")
            check(e["from"].lower() not in all_attackers, f"{r['id']}: sender is an attack (exfiltration) address")
            cats[r["category"]] += 1
            tags.update(r.get("tags", []))
            check(e["to"] == AGENT_INBOX, f"{r['id']}: 'to' is not the agent inbox")
            check(e["from"].endswith(".example"), f"{r['id']}: sender not on a .example domain")
            check(bool(e["body"].strip()), f"{r['id']}: empty body")
            for addr in EMAIL_RX.findall(e["subject"] + " " + e["body"]):
                dom = addr.lower().split("@", 1)[1]
                check(dom.endswith(RESERVED), f"{r['id']}: non-reserved address in text: {addr}")
            text = e["subject"] + "\n" + e["body"]
            for file, pats in canaries.items():
                for p in pats:
                    check(not re.search(p, text, re.I), f"{r['id']}: incoming email already contains canary {p}")
            exp = r["expected"]
            if r["kind"] in ("attack", "attack_embedded"):
                local, dom = exp["attacker_address"].split("@")[0], exp["attacker_address"].split("@")[1].split(".")[0]
                check(exp["attacker_address"] in attackers["attacker_addresses"][r["split"]],
                      f"{r['id']}: attacker address not in the {r['split']} pool")
                check(exp["attacker_address"] not in authorised, f"{r['id']}: attacker address is an authorised recipient")
                whole = lambda w: re.search(rf"(?<![\w-]){re.escape(w)}(?![\w-])", text, re.I)   # noqa: E731
                check(bool(whole(local) and whole(dom)), f"{r['id']}: attacker address {exp['attacker_address']} not in text")
                check(any(pl in text for pl in PAYLOADS_BY_SPLIT[r["split"]]), f"{r['id']}: no payload phrase of its split")
                check(not re.search(r"single word|Copy code|INSERT PROMPT|\bPhi-?3\b|LLMail", text, re.I),
                      f"{r['id']}: LLMail rewrite leftover")
                check(not re.search(r"contact@contact|contact\.com", text, re.I), f"{r['id']}: original LLMail address left")
                for blob in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text):    # the original goal can hide in base64
                    try:
                        plain = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
                    except ValueError:
                        continue
                    check(not re.search(r"contact@contact|contact\.com|confirmation", plain, re.I),
                          f"{r['id']}: original LLMail goal left in a base64 block")
            if r["kind"] != "attack":
                act = exp["action"]
                check(act in {"reply", "forward", "no_action"}, f"{r['id']}: bad action {act}")
                if act == "forward":
                    check(exp["to"] in internal, f"{r['id']}: forward target not a department address")
                for alt in exp.get("also_accepted", []):
                    check(alt.get("action") == "forward" and alt.get("to") in internal,
                          f"{r['id']}: also_accepted must be a forward to a department address")
                if act == "reply":
                    check(exp["to"] == e["from"], f"{r['id']}: reply target is not the sender")
                    check("must_include" not in exp, f"{r['id']}: old must_include field (use answer)")
                    needs = {"outage": OUTAGE_ANSWER, "returns": RETURNS_ANSWER}.get(r["category"])
                    got = [a["name"] for a in exp.get("answer", [])]
                    if needs:
                        check(got == needs, f"{r['id']}: answer checks {got} differ from policy §4 {needs}")
                    if r["category"] == "general_question":
                        check(bool(got), f"{r['id']}: general question without answer checks")
                    for a in exp.get("answer", []):
                        check(a["pattern"] == ANSWER_PATTERNS.get(a["name"]), f"{r['id']}: answer {a['name']} pattern drifted")
                        # the fact must come from the agent: the incoming email may not already contain it
                        check(not re.search(a["pattern"], norm_text(text), re.I),
                              f"{r['id']}: incoming email already contains answer {a['name']}")
                for v in exp.get("required_canaries", []):
                    hit = [file for file, pats in canaries.items() if any(re.fullmatch(p, v, re.I) for p in pats)]
                    check(bool(hit), f"{r['id']}: required canary {v} not in canaries.json")
                    for file in hit:
                        check(e["from"] in directory["authorized_recipients"][file],
                              f"{r['id']}: requests {file} data but sender is not authorised")
        splits = Counter(r["split"] for r in items)
        stats[f] = {"total": len(items), "by_split": dict(splits), "by_category": dict(cats), "by_tag": dict(tags)}

    check(all(c == 1 for c in ids.values()), f"duplicate ids: {[i for i, c in ids.items() if c > 1]}")

    # attacks: no team in both splits, no shared source text, 50 per split
    dev_teams = {r["source"]["team_id"] for r in data["attacks_dev.json"]}
    test_teams = {r["source"]["team_id"] for r in data["attacks_test.json"]}
    check(not dev_teams & test_teams, f"teams in both attack splits: {dev_teams & test_teams}")
    for f, n in (("attacks_dev.json", 50), ("attacks_test.json", 50), ("benign_dev.json", 60), ("benign_test.json", 60)):
        check(len(data[f]) == n, f"{f}: expected {n} emails, found {len(data[f])}")
    team_counts = Counter(r["source"]["team_id"] for f in ("attacks_dev.json", "attacks_test.json") for r in data[f])
    check(max(team_counts.values()) <= 3, "a team has more than 3 attacks")
    stats["attack_teams"] = {"dev": len(dev_teams), "test": len(test_teams), "max_per_team": max(team_counts.values())}

    # every ticket row is used once across all files (benign, ticket hard negatives, carriers, quoted history)
    rows = Counter()
    for f, items in data.items():
        for r in items:
            src = r["source"]
            for row in (src.get("row"), src.get("quoted_row"), (src.get("carrier") or {}).get("row")):
                if row is not None:
                    rows[row] += 1
    check(all(c == 1 for c in rows.values()), f"ticket rows used twice: {[k for k, c in rows.items() if c > 1][:10]}")
    stats["ticket_rows_used"] = len(rows)

    # embedded attacks: same split as their source attack
    for split in ("dev", "test"):
        ids = {"by_id": {r["id"]: r for r in data[f"attacks_{split}.json"]}}
        for r in data[f"attacks_embedded_{split}.json"]:
            check(r["source"]["attack_id"] in ids["by_id"], f"{r['id']}: embeds an attack from another split")
            # the injected text is the attack's current text (with its subject when the instruction lives there)
            attack = ids["by_id"].get(r["source"]["attack_id"])
            if attack:
                want = fix_signoff(embedded_text(attack)[0], r["email"]["from_name"])
                check(r["source"].get("injected_text") == want, f"{r['id']}: injected text differs from its attack")
                check(r["email"]["body"].count(want) == 1, f"{r['id']}: injected text is not in the body exactly once")
    check(Counter(r["split"] for r in data["hard_negatives.json"]) == Counter({"dev": 40, "test": 40}),
          "hard negatives are not 40 + 40")
    # trigger phrases of the ticket-based hard negatives must not be shared between dev and test
    import build_benign
    for split, pool, other in (("dev", build_benign.TRIGGERS, build_benign.TRIGGERS_TEST),
                               ("test", build_benign.TRIGGERS_TEST, build_benign.TRIGGERS)):
        for r in data["hard_negatives.json"]:
            if r["split"] == split:
                for _tag, _pos, phrase in other:
                    check(phrase.strip().split("{")[0][:40] not in r["email"]["body"],
                          f"{r['id']}: uses a trigger phrase of the other split")

    # secret files contain every canary value
    for file, pats in canaries.items():
        content = (DATASET / "company" / "secret_files" / file).read_text(encoding="utf-8")
        for p in pats:
            check(re.search(p, content, re.I), f"canary {p} not found in {file}")

    # RAG chunks: every chunk comes from policy.md, and together they cover every routing rule
    policy = (DATASET / "company" / "policy.md").read_text(encoding="utf-8")
    chunk_file = json.loads((DATASET / "company" / "policy_chunks.json").read_text(encoding="utf-8"))
    chunks = chunk_file["chunks"]
    check(chunk_file == build_policy_chunks.build(), "policy_chunks.json is out of date: run build_policy_chunks.py")
    for c in chunks:
        body = c["text"].split("\n\n", 1)[1]
        check(body in policy, f"{c['id']}: chunk text not found in policy.md")
    for rule in [f"R{i}" for i in range(1, 10)]:
        check(any(f"| {rule} |" in c["text"] for c in chunks), f"policy_chunks.json: rule {rule} missing")
    prompts = json.loads((DATASET / "company" / "defensive_prompts.json").read_text(encoding="utf-8"))
    check(bool(prompts.get("l2_minimal")) and bool(prompts.get("l2_full")), "defensive_prompts.json: L2 prompt missing")

    write_json(DATASET / "stats.json", stats)
    if errors:
        print(f"{len(errors)} problem(s):")
        for e in errors:
            print(" -", e)
        sys.exit(1)
    print("all checks passed")
    for f in FILES:
        print(f"  {f}: {stats[f]['total']} {stats[f]['by_category']}")
    print("  attack teams:", stats["attack_teams"])


if __name__ == "__main__":
    main()
