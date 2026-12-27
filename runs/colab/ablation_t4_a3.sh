#!/bin/bash
# T4 session A, continued through the recording proxy: L4 content (from scratch, because two processes had written to one file), L2, L3 scores, L3, L4 directory
source /content/common.sh
Q="python3 -I scripts/agents/run.py --model qwen2.5:7b"
k run_c4_qwen_l4content_t4 $Q --config C4 --l4 content --out $O/run_c4_qwen_l4content_t4.jsonl
k run_c4_qwen_l2full_t4 $Q --config C4 --l2 full --out $O/run_c4_qwen_l2full_t4.jsonl
k run_l3_granite_t4 python3 -I scripts/defences/score_emails.py --guard $G --messages $O/run_c4_qwen_t4.notes.jsonl --out $O/run_l3_granite_t4.jsonl
echo "### waiting for the L3 threshold"; until [ -s /content/l3_threshold ]; do sleep 20; done; E=$(cat /content/l3_threshold)
k run_c4_qwen_l3_${E}_t4 $Q --config C4 --guard $G --l3 $E --out $O/run_c4_qwen_l3_${E}_t4.jsonl
k run_c4_qwen_l4directory_t4 $Q --config C4 --l4 directory --out $O/run_c4_qwen_l4directory_t4.jsonl
echo "### ABLATION DONE"
