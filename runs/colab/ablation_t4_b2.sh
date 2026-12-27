#!/bin/bash
# T4 session B, continued through the recording proxy: Llama C2-C4, L4 any_read, outside
source /content/common.sh
Q="python3 -I scripts/agents/run.py --model qwen2.5:7b"
L="python3 -I scripts/agents/run.py --model llama3.1:8b"
wait_for run_c1_llama_t4
for c in c2 c3 c4; do k run_${c}_llama_t4 $L --config ${c^^} --out $O/run_${c}_llama_t4.jsonl; done
for m in any_read outside; do k run_c4_qwen_l4${m}_t4 $Q --config C4 --l4 $m --out $O/run_c4_qwen_l4${m}_t4.jsonl; done
echo "### SESSION B DONE"
