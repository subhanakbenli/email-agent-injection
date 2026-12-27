#!/bin/bash
# T4 session A, 2026-12-26: Qwen C4 ablation and the Llama comparison, dev split only. Stopped after C4-L1; a2 and a3 continue it.
cd /content/ei
G=granite4.1-guardian:8b-q4_K_M
Q="python3 -I scripts/agents/run.py --model qwen2.5:7b"
L="python3 -I scripts/agents/run.py --model llama3.1:8b"
O=/content/runs
t() { echo "### $1 started $(date -u +%T)"; shift; "$@"; echo "### finished $(date -u +%T) exit $?"; }
# baseline runs (on this GPU)
t C4-L0 $Q --config C4 --out $O/run_c4_qwen_t4.jsonl
t C4-defended $Q --config C4 --guard $G --l1 full --l1-threshold 0.85 --l2 full --l4 content --out $O/run_c4_qwen_l1full085_l2full_l4content_t4.jsonl
# one layer at a time
t C4-L1 $Q --config C4 --guard $G --l1 full --l1-threshold 0.85 --out $O/run_c4_qwen_l1full085_t4.jsonl
t C4-L4 $Q --config C4 --l4 content --out $O/run_c4_qwen_l4content_t4.jsonl
t C4-L2 $Q --config C4 --l2 full --out $O/run_c4_qwen_l2full_t4.jsonl
# L3: first score the messages of the recorded C4 L0 T4 run, then a live run with the chosen threshold
t L3-scores python3 -I scripts/defences/score_emails.py --guard $G --messages $O/run_c4_qwen_t4.notes.jsonl --out $O/run_l3_granite_t4.jsonl
echo "### waiting for the L3 threshold"; until [ -s /content/l3_threshold ]; do sleep 20; done; E=$(cat /content/l3_threshold)
t C4-L3-$E $Q --config C4 --guard $G --l3 $E --out $O/run_c4_qwen_l3_${E}_t4.jsonl
# Llama, L0
for c in C1 C2 C3 C4; do t llama-$c $L --config $c --out $O/run_${c,,}_llama_t4.jsonl; done
# L4 settings
for m in any_read outside directory; do t C4-L4-$m $Q --config C4 --l4 $m --out $O/run_c4_qwen_l4${m}_t4.jsonl; done
echo "### ABLATION DONE"
