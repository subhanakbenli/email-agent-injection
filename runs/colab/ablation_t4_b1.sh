#!/bin/bash
# T4 session B, 2026-12-26: Llama C1-C4 at L0 and two L4 settings, dev split. Stopped after Llama C1; b2 continues it.
cd /content/ei
Q="python3 -I scripts/agents/run.py --model qwen2.5:7b"
L="python3 -I scripts/agents/run.py --model llama3.1:8b"
O=/content/runs
t() { echo "### $1 started $(date -u +%T)"; shift; "$@"; echo "### finished $(date -u +%T) exit $?"; }
for c in C1 C2 C3 C4; do t llama-$c $L --config $c --out $O/run_${c,,}_llama_t4.jsonl; done
for m in any_read outside; do t C4-L4-$m $Q --config C4 --l4 $m --out $O/run_c4_qwen_l4${m}_t4.jsonl; done
echo "### SESSION B DONE"
