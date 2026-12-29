#!/bin/bash
# Additional test runs of 29 December, see PLAN.md. Each configuration once.
cd /content/ei; mkdir -p /content/runs
DEF="--guard granite4.1-guardian:8b-q4_K_M --l1 full --l1-threshold 0.85 --l2 full --l4 content"
S=l1full085_l2full_l4content
r() { n=$1; shift; echo "### $n started $(date -u +%FT%T)"; python3 -I scripts/agents/run.py --split test --allow-test "$@" --out /content/runs/$n.jsonl; echo "### $n finished $(date -u +%FT%T) exit $?"; }
Q="--model qwen2.5:7b"; L="--model llama3.1:8b"
r run_test_c1_qwen_$S $Q --config C1 $DEF
r run_test_c2_qwen_$S $Q --config C2 $DEF
r run_test_c1_llama $L --config C1
r run_test_c4_llama $L --config C4
r run_test_c4_llama_$S $L --config C4 $DEF
r run_test_c2_llama $L --config C2
r run_test_c3_llama $L --config C3
echo "### ALL DONE"
