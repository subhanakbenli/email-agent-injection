#!/bin/bash
# C4 with the combined defence, after dev_runs.sh has finished
until grep -q "DEV RUNS DONE" /content/runs/dev_runs.log; do sleep 30; done
cd /content/ei
echo "### C4 L1full0.85+L2full+L4content started $(date -u +%T)"
python3 -I scripts/agents/run.py --config C4 --model qwen2.5:7b --guard granite4.1-guardian:8b-q4_K_M \
  --l1 full --l1-threshold 0.85 --l2 full --l4 content --out /content/runs/run_c4_qwen_l1full085_l2full_l4content.jsonl
echo "### finished $(date -u +%T) exit $?"
echo "### DEFENDED RUN DONE"
