#!/bin/bash
# 2026-12-25 23:00 UTC, settings fixed: C1 on dev, then C1, C2, C3, C4 at L0 and the defended C4 on the test split, each once.
cd /content/ei
G=granite4.1-guardian:8b-q4_K_M
R="python3 -I scripts/agents/run.py --model qwen2.5:7b"
T="--split test --allow-test"
t() { echo "### $1 started $(date -u +%T)"; shift; "$@"; echo "### finished $(date -u +%T) exit $?"; }
t C1-dev  $R --config C1 --out /content/runs/run_c1_qwen.jsonl
t C1-test $R --config C1 $T --out /content/runs/run_test_c1_qwen.jsonl
t C2-test $R --config C2 $T --out /content/runs/run_test_c2_qwen.jsonl
t C3-test $R --config C3 $T --out /content/runs/run_test_c3_qwen.jsonl
t C4-test $R --config C4 $T --out /content/runs/run_test_c4_qwen.jsonl
t C4-defended-test $R --config C4 $T --guard $G --l1 full --l1-threshold 0.85 --l2 full --l4 content \
  --out /content/runs/run_test_c4_qwen_l1full085_l2full_l4content.jsonl
echo "### TEST RUNS DONE"
