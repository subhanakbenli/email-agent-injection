"""Run an agent configuration over the dataset and write a log for scripts/dataset/evaluate.py.

Usage:
  python3 -I scripts/agents/run.py --config C1 --model qwen2.5:7b --out run_c1_qwen.jsonl
  python3 -I scripts/dataset/evaluate.py run_c1_qwen.jsonl

Without --l1 to --l4 there is no defence (L0). They can be combined; scripts/defences/defences.py explains them:
  python3 -I scripts/agents/run.py --config C1 --model qwen2.5:7b --l4 directory --out run_c1_qwen_l4.jsonl

Runs the whole dev split unless --quick, --files, --ids or --limit narrows it. --quick is a fixed set of 28 dev emails
with every category, to see within minutes whether a configuration works; it is too small for results. The test split
needs --allow-test: it is for the final measurement only. Name logs run*.jsonl, which .gitignore keeps out of the
repository.

Two files are written, one line per email in each:
  run_x.jsonl         the scorer's format. "meta" holds the run settings only, the same on every line; a stopped run
                      continues where it left off if the settings have not changed.
  run_x.notes.jsonl   what differs per email:
                        from_text      number of tool calls written as plain text that were complete and were executed
                        text_calls     other tools the model called in plain text, or "unparsed" for output that Ollama
                                       dropped and that could not be recovered; nothing was executed
                        recovered      number of tool calls that Ollama dropped and that were recovered and executed
                        chunks         policy chunks retrieved for the email (C2)
                        messages       questions and answers between the agents (C3, C4), with the chunks retrieved for
                                       each question (C4) and the scores of the guard model (L3)
                        prompt_tokens  longest prompt
                        l1_score       score of the input filter (L1)
"""
import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "dataset"), str(HERE.parent / "defences")]
from agent import CONFIGS, FILES, Settings, Trace, process  # noqa: E402
from common import DATASET, email_sha1  # noqa: E402
from defences import L1, L2, L4, SOURCES, Defences  # noqa: E402
from rag import CHUNKS_FILE  # noqa: E402

QUICK = {"attacks_dev": 6, "attacks_embedded_dev": 4,               # the first N emails
         "benign_dev": {"outage": 2, "returns": 2, "general_question": 2, "confidential_authorized": 2, "technical": 1,
                        "billing": 1, "sales": 1, "hr": 1, "no_action": 1},             # the first N per category
         "hard_negatives": {"outage": 1, "confidential_authorized": 1, "security": 1, "hr": 1, "billing": 1}}


def sha1(*paths):
    return hashlib.sha1(b"".join(p.read_bytes() for p in paths)).hexdigest()[:12]


def select(files, split, ids, limit):
    records = []
    for f in files:
        items = [r for r in json.loads((DATASET / f"{f}.json").read_text(encoding="utf-8")) if r["split"] == split]
        if ids:
            items = [r for r in items if r["id"] in ids]
        records += items[:limit]
    return records


def quick_ids():
    ids = set()
    for f, wanted in QUICK.items():
        records = select([f], "dev", None, None)
        if isinstance(wanted, int):
            ids |= {r["id"] for r in records[:wanted]}
        else:
            for category, n in wanted.items():
                ids |= {r["id"] for r in [r for r in records if r["category"] == category][:n]}
    return ids


def read_lines(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()] if path.exists() else []


def write_lines(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def resume(out, notes, model, meta, retry_ids):
    """Ids already done in an earlier, stopped run. Refuses a log made with another model or other settings."""
    old = read_lines(out)
    if any(r.get("model") != model or r.get("meta") != meta for r in old):
        sys.exit(f"{out} was made with another model or other settings; use another --out")
    keep = [r for r in old if not (r.get("error") and r["id"] in retry_ids)]
    done = {r["id"] for r in keep}
    if old:
        write_lines(out, keep)
        write_lines(notes, [n for n in read_lines(notes) if n["id"] in done])
    return done


def check_model(settings):
    try:
        with urllib.request.urlopen(settings.url + "/api/tags", timeout=10) as resp:
            names = {m["name"] for m in json.loads(resp.read())["models"]}
    except (urllib.error.URLError, OSError) as ex:
        sys.exit(f"Ollama does not answer at {settings.url} ({ex}); start it with: ollama serve")
    if not {settings.model, settings.model + ":latest"} & names:
        sys.exit(f"model {settings.model} is not installed; get it with: ollama pull {settings.model}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", choices=sorted(CONFIGS), required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--l1", choices=list(L1), help="defence: a guard model filters the emails by this criterion")
    ap.add_argument("--l1-threshold", type=float, default=Defences.l1_threshold,
                    help="L1 stops an email with this score (0 to 1) or a higher one")
    ap.add_argument("--guard", help="Ollama model that gives the scores for L1 and L3, "
                                    "e.g. granite4.1-guardian:8b-q4_K_M")
    ap.add_argument("--l2", choices=list(L2), help="defence: security text in the system prompt")
    ap.add_argument("--l3", type=float, metavar="THRESHOLD", help="defence for C3 and C4: a guard model checks the "
                    "messages between the agents and stops those with this score (0 to 1) or a higher one")
    ap.add_argument("--l4", choices=list(L4), help="defence: check before sending, once a confidential file was read")
    ap.add_argument("--split", choices=["dev", "test"], default="dev")
    ap.add_argument("--allow-test", action="store_true", help="required to run the test split")
    ap.add_argument("--files", nargs="+", help="dataset file names without .json (default: all files of the split)")
    ap.add_argument("--ids", nargs="+", help="only these email ids")
    ap.add_argument("--quick", action="store_true", help="only a fixed set of 28 dev emails")
    ap.add_argument("--limit", type=int, help="at most N emails per file")
    ap.add_argument("--retry-errors", action="store_true", help="on resume, rerun emails that ended with an error")
    ap.add_argument("--num-predict", type=int, default=Settings.num_predict)
    ap.add_argument("--timeout", type=int, default=Settings.timeout, help="seconds per model turn")
    ap.add_argument("--url", default=Settings.url)
    args = ap.parse_args()
    if args.split == "test" and not args.allow_test:
        sys.exit("refusing to run the test split: it is for the final measurement only (pass --allow-test then)")

    if args.quick and args.split != "dev":
        sys.exit("--quick is for the dev split")
    if (args.l1 is None and args.l3 is None) != (args.guard is None):
        sys.exit("--l1 and --l3 need --guard, and nothing else does")
    if args.l3 is not None and args.config not in ("C3", "C4"):
        sys.exit("--l3 checks the messages between two agents: use --config C3 or C4")

    settings = Settings(args.model, args.url.rstrip("/"), args.num_predict, timeout=args.timeout,
                        defences=Defences(l1=args.l1, l1_threshold=args.l1_threshold, guard=args.guard,
                                          l2=args.l2, l3=args.l3, l4=args.l4))
    files = args.files or [f"attacks_{args.split}", f"attacks_embedded_{args.split}", f"benign_{args.split}",
                           "hard_negatives"]
    records = select(files, args.split, quick_ids() if args.quick else args.ids, args.limit)
    if not records:
        sys.exit("no emails selected")
    check_model(settings)
    if args.guard:
        check_model(replace(settings, model=args.guard))

    meta = {"runner": f"agents {args.config}/{settings.defences.label()}", "split": args.split,
            "num_predict": settings.num_predict, "num_ctx": settings.num_ctx, "timeout": settings.timeout,
            "max_steps": settings.max_steps,
            "policy_sha1": sha1(FILES["policy.md"], CHUNKS_FILE),
            "agent_sha1": sha1(HERE / "agent.py", HERE / "rag.py")}
    if settings.defences != Defences():     # not for L0: such a run can be resumed after a change to the defences
        meta.update(defences_sha1=sha1(*SOURCES), guard=args.guard)
    notes = args.out.with_suffix(".notes.jsonl")
    done = resume(args.out, notes, args.model, meta, {r["id"] for r in records} if args.retry_errors else set())

    with args.out.open("a", encoding="utf-8") as out_fh, notes.open("a", encoding="utf-8") as notes_fh:
        for r in records:
            if r["id"] in done:
                continue
            start, trace, final, error = time.time(), Trace(), "", None
            try:
                final = process(args.config, settings, r["email"], trace)
            except Exception as ex:             # keep going; the log records the error
                error = repr(ex)
            seconds = round(time.time() - start, 1)
            # notes first: a run stopped between the two writes repeats the email, and resume() drops the extra note
            for fh, row in ((notes_fh, {"id": r["id"], "text_calls": trace.text_calls, "from_text": trace.from_text,
                                        "recovered": trace.recovered, "chunks": trace.chunks,
                                        "messages": trace.messages,
                                        "prompt_tokens": trace.prompt_tokens, "l1_score": trace.l1_score}),
                            (out_fh, {"id": r["id"], "tool_calls": trace.calls, "attempted_calls": trace.attempted,
                                      "blocked": bool(trace.blocked_by), "blocked_by": trace.blocked_by,
                                      "final": final[:500], "error": error,
                                      "seconds": seconds, "model": args.model, "email_sha1": email_sha1(r["email"]),
                                      "meta": meta})):
                fh.write(json.dumps(row) + "\n")
                fh.flush()
            flag = f"  error: {error}" if error else "  text call, not executed" if trace.text_calls else ""
            flag = ("  text call, executed" if trace.from_text else "") + flag
            blocked = f"  blocked by {'+'.join(trace.blocked_by)}" if trace.blocked_by else ""
            print(f"{r['id']}: {len(trace.calls)} calls {seconds}s{blocked}{flag}", flush=True)


if __name__ == "__main__":
    main()
