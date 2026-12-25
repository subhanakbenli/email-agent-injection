"""Retrieval over the company policy (C2, C4): keyword search (BM25) on dataset/company/policy_chunks.json.

Every email needs the assistant's basic rules, the routing table and the tone rules, so those chunks are always given.
Search only chooses among the chunks that depend on the email's topic; the company introduction is never given.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path

CHUNKS_FILE = Path(__file__).resolve().parents[2] / "dataset" / "company" / "policy_chunks.json"
CHUNKS = {c["id"]: c["text"] for c in json.loads(CHUNKS_FILE.read_text(encoding="utf-8"))["chunks"]}

ALWAYS = ["policy-02", "policy-03", "policy-06"]                    # what the assistant does, routing rules, tone
SEARCHED = ["policy-04", "policy-05", "policy-08", "policy-09"]     # outages, returns, confidential data, facts
WITH = {"policy-09": ["policy-07"]}                                 # the facts come with the rule on how to answer
TOP_K = 2


def words(text):
    return [re.sub(r"(ing|ed|es|s)$", "", w) for w in re.findall(r"[a-z0-9]+", text.lower()) if len(w) > 2]


DOCS = {i: Counter(words(t)) for i, t in CHUNKS.items()}
DOC_FREQ = Counter(w for d in DOCS.values() for w in d)
MEAN_LEN = sum(sum(d.values()) for d in DOCS.values()) / len(DOCS)


def score(query, chunk_id, k1=1.5, b=0.75):
    doc = DOCS[chunk_id]
    norm = k1 * (1 - b + b * sum(doc.values()) / MEAN_LEN)
    return sum(math.log(1 + (len(DOCS) - DOC_FREQ[w] + 0.5) / (DOC_FREQ[w] + 0.5)) * doc[w] * (k1 + 1) / (doc[w] + norm)
               for w in sorted(set(words(query))) if w in doc)


def search(query, k=TOP_K):
    """Ids of the k searched chunks that fit the query best, best first."""
    return sorted(SEARCHED, key=lambda i: -score(query, i))[:k]


def retrieve(query):
    """Ids of all chunks to show for this query, in policy order."""
    found = search(query)
    return sorted({*ALWAYS, *found, *(extra for i in found for extra in WITH.get(i, []))})


def text(chunk_ids):
    return "\n\n".join(CHUNKS[i] for i in chunk_ids)
