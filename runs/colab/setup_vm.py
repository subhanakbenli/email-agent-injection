import subprocess, os, time
def sh(c):
    print("$", c, flush=True)
    r = subprocess.run(c, shell=True, capture_output=True, text=True)
    print((r.stdout + r.stderr)[-1500:], flush=True)
sh("mkdir -p /content/ei && tar -xzf /content/repo.tgz -C /content/ei && ls /content/ei")
sh("nvidia-smi --query-gpu=name,memory.total --format=csv")
sh("apt-get -qq install -y zstd >/dev/null 2>&1; curl -fsSL https://ollama.com/install.sh | sh 2>&1 | tail -3")
env = dict(os.environ, OLLAMA_HOST="127.0.0.1:11434", OLLAMA_KEEP_ALIVE="24h", OLLAMA_MAX_LOADED_MODELS="2",
           OLLAMA_NUM_PARALLEL=os.environ.get("NP", "1"))
subprocess.Popen("nohup ollama serve > /content/ollama.log 2>&1 &", shell=True, env=env)
time.sleep(5)
sh("ollama --version")
for model in ("qwen2.5:7b", "llama3.1:8b", "granite4.1-guardian:8b-q4_K_M"):
    sh(f"ollama pull {model} 2>&1 | tail -1")
sh("ollama list")
