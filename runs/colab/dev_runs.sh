#!/bin/bash
cd /content/ei
G=granite4.1-guardian:8b-q4_K_M
R="python3 -I scripts/agents/run.py --model qwen2.5:7b"
t() { echo "### $1 started $(date -u +%T)"; shift; "$@"; echo "### finished $(date -u +%T) exit $?"; }
t L1 python3 -I scripts/defences/score_emails.py --guard $G --out /content/runs/run_l1_granite.jsonl
t C2 $R --config C2 --out /content/runs/run_c2_qwen.jsonl
t C3 $R --config C3 --out /content/runs/run_c3_qwen.jsonl
t C4 $R --config C4 --out /content/runs/run_c4_qwen.jsonl
echo "### DEV RUNS DONE"
