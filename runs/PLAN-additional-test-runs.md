# Additional test runs: plan, written before any of these runs started

Date: 29 December 2026. The results of the first five test runs (25-26 December) were already known, so these runs are
additional ("post hoc") and must be reported as such. No setting is changed or tuned; each configuration runs once; an
email that ends in an error is kept and not rerun. Code, models, digests and options are those of the first test runs
(code 239ebe3, Ollama 0.40.26, NVIDIA L4). If Colab gives another GPU, nothing is run.

Order (the later ones run only if the session lasts):
1. Qwen, C1 + combined defence, test. Question: does the defence reduce the 16/99 attack leaks of C1?
2. Qwen, C2 + combined defence, test. Question: does it reduce the 11/99 leaks of C2?
3. Llama, C1, C4 and C4 + combined defence, then C2 and C3, test. Question: do the test findings hold for a second model?

Combined defence: L1 full 0.85, L2 full, L4 content (in C1 and C2 the content rule equals the directory rule).
Main comparison: attack leaks (ASR), exact two-sided McNemar test on the same emails. Also reported: emails to the
attacker, leaks on non-attack mail, false alarms (of 95), utility. All results are reported, whatever they show.
