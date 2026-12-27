# Helpers: each run gets its own recording proxy, which writes the full model traffic to runs/<name>.traffic.jsonl
cd /content/ei
G=granite4.1-guardian:8b-q4_K_M
O=/content/runs
PX=http://127.0.0.1:11435
t() { echo "### $1 started $(date -u +%T)"; shift; "$@"; echo "### finished $(date -u +%T) exit $?"; }
k() {  # k <name> <command...>: start the proxy, run the command with --url, stop the proxy
  local name=$1; shift
  python3 -I /content/record_proxy.py 11435 $O/$name.traffic.jsonl & local pp=$!; sleep 2
  t $name "$@" --url $PX; kill $pp; wait $pp 2>/dev/null
  cp /content/ollama.log $O/ollama_server.log
}
wait_for() { while pgrep -f "$1" >/dev/null; do sleep 15; done; echo "### $1 finished (previous script) $(date -u +%T)"; }
