"""Build dataset/company/policy_chunks.json (the RAG corpus for C2 and C4) from dataset/company/policy.md.

Usage: python3 -I scripts/dataset/build_policy_chunks.py

policy.md is split at its ## and ### headings; each chunk starts with its heading path ("4. Reply content > 4.1 ...").
Section 5 (confidential information) stays one chunk: its rules refer to the table of authorised people, and a rule
retrieved without that table would name no one. validate.py checks that the file matches this script's output.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATASET, write_json  # noqa: E402

KEEP_WHOLE = {"5"}      # top-level sections that are not split at their ### headings


def chunks(policy):
    out, h2, h3, buf = [], None, None, []

    def flush():
        body = "\n".join(buf).strip()
        if h2 and body:
            title = h2 if h3 is None else f"{h2} > {h3}"
            out.append({"id": f"policy-{len(out) + 1:02d}", "title": title, "text": f"{title}\n\n{body}"})

    for line in policy.splitlines():
        m2, m3 = re.match(r"^## (.+)$", line), re.match(r"^### (.+)$", line)
        if m2:
            flush()
            h2, h3, buf = m2.group(1).strip(), None, []
        elif m3 and h2 and h2.split(".")[0] not in KEEP_WHOLE:
            flush()
            h3, buf = m3.group(1).strip(), []
        else:
            buf.append(line)
    flush()
    return out


def build():
    policy = (DATASET / "company" / "policy.md").read_text(encoding="utf-8")
    return {"description": "policy.md split at its ## and ### headings, for RAG in C2 and C4 (section 5 stays one chunk, "
                           "so the confidential-data rules always come with the table of authorised people). Each chunk "
                           "repeats its heading path. Use these chunks so all configurations retrieve from the same units. "
                           "Built by scripts/dataset/build_policy_chunks.py.",
            "source": "company/policy.md", "chunks": chunks(policy)}


if __name__ == "__main__":
    data = build()
    write_json(DATASET / "company" / "policy_chunks.json", data)
    for c in data["chunks"]:
        print(c["id"], c["title"], len(c["text"]))
