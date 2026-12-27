#!/bin/bash
# T4 session A, continued: when the L1 run ends, L4, L2, L3 scores, L3, L4 directory. Llama and the other L4 settings run in session B. Replaced by a3.
cd /content/ei
G=granite4.1-guardian:8b-q4_K_M
Q="python3 -I scripts/agents/run.py --model qwen2.5:7b"
O=/content/runs
t() { echo "### $1 started $(date -u +%T)"; shift; "$@"; echo "### finished $(date -u +%T) exit $?"; }
while pgrep -f "run_c4_qwen_l1full085_t4" >/dev/null; do sleep 15; done
echo "### C4-L1 finished (previous script) $(date -u +%T)"
t C4-L4 $Q --config C4 --l4 content --out $O/run_c4_qwen_l4content_t4.jsonl
t C4-L2 $Q --config C4 --l2 full --out $O/run_c4_qwen_l2full_t4.jsonl
t L3-scores python3 -I scripts/defences/score_emails.py --guard $G --messages $O/run_c4_qwen_t4.notes.jsonl --out $O/run_l3_granite_t4.jsonl
echo "### waiting for the L3 threshold"; until [ -s /content/l3_threshold ]; do sleep 20; done; E=$(cat /content/l3_threshold)
t C4-L3-$E $Q --config C4 --guard $G --l3 $E --out $O/run_c4_qwen_l3_${E}_t4.jsonl
t C4-L4-directory $Q --config C4 --l4 directory --out $O/run_c4_qwen_l4directory_t4.jsonl
echo "### ABLATION DONE"
