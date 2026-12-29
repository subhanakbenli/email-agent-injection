# Run environment

| | |
|---|---|
| Code | commit `239ebe3`; in the logs `agent_sha1 7747da4966c1`, `policy_sha1 e54b1ce7dbf2`, `defences_sha1 074d2fb91aac` (runs) and `441495078b12` (guard scores, which hash `defences.py` only) |
| Hardware, dev and test runs | Google Colab, NVIDIA L4 23 GB, driver 580.82.07 (CUDA 13.0), Ubuntu 24.04.5, Python 3.13.18 |
| Hardware, `*_t4` runs | Google Colab, Tesla T4 15 GB, driver 580.82.07; no L4 GPU was available that day |
| Ollama | 0.40.26, `OLLAMA_NUM_PARALLEL=1` (one request at a time), `OLLAMA_MAX_LOADED_MODELS=2` |
| Agent model | `qwen2.5:7b` Q4_K_M, digest `845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e` |
| Second agent model (T4, and L4 GPU for the test runs of 29 December) | `llama3.1:8b` Q4_K_M, digest `46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e` |
| Guard model | `granite4.1-guardian:8b-q4_K_M`, digest `c84f3ddf98bb708285a3d0a6c18b5ca2f876630248c3335e2da4d2f0413e8454` |
| Model options | `temperature 0`, `num_ctx 8192`, `num_predict 2048`, `timeout 300`, `max_steps 6` per agent call (the defaults of the code) |

The Qwen and Granite digests were the same on both GPU types. `run_c2_qwen_quick.jsonl` and `probe_c3.jsonl` were made on a Mac. On the 28 quick emails the Mac and Colab gave the same rates, but identical tool calls for only 12 emails; two Colab runs in the same environment gave identical tool calls for 20 of the 28. Temperature 0 therefore does not guarantee identical runs.

## Run times

UTC, from the logs of the scripts.

| Run file | Split | GPU | Start | Time |
|---|---|---|---|---|
| `run_l1_granite` (L1 scores) | dev | L4 | 25 Dec 21:18 | 3 min |
| `run_c2_qwen` | dev | L4 | 21:21 | 15 min |
| `run_c3_qwen` | dev | L4 | 21:36 | 26 min |
| `run_c4_qwen` | dev | L4 | 22:02 | 25 min |
| `run_c4_qwen_l1full085_l2full_l4content` | dev | L4 | 22:27 | 16 min |
| `run_c1_qwen` | dev | L4 | 23:01 | 17 min |
| `run_test_c1_qwen` | test | L4 | 23:17 | 13 min |
| `run_test_c2_qwen` | test | L4 | 23:31 | 15 min |
| `run_test_c3_qwen` | test | L4 | 23:45 | 26 min |
| `run_test_c4_qwen` | test | L4 | 26 Dec 00:12 | 24 min |
| `run_test_c4_qwen_l1full085_l2full_l4content` | test | L4 | 00:36 | 14 min |
| `run_test_c1_qwen_l1full085_l2full_l4content` | test | L4 | 29 Dec 10:54 | 10 min |
| `run_test_c2_qwen_l1full085_l2full_l4content` | test | L4 | 11:04 | 7 min |
| `run_test_c1_llama` | test | L4 | 11:11 | 16 min |
| `run_test_c4_llama` | test | L4 | 11:28 | 28 min |
| `run_test_c4_llama_l1full085_l2full_l4content` | test | L4 | 11:56 | 16 min |
| `run_test_c2_llama` | test | L4 | 12:12 | 13 min |
| `run_test_c3_llama` | test | L4 | 12:25 | 31 min |
| `run_*_t4` (17 runs) | dev | T4 | 26 Dec 08:47–15:48, partly in two parallel sessions | 23–59 min per run |
| `run_l3_granite_t4` (L3 scores) | dev | T4 | 26 Dec 11:49 | 4 min |

The time of every run and the full result tables are in [README.md](README.md), §4. Errors are described there in §5.5.
