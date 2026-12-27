import subprocess
subprocess.Popen(["bash", "-c", "nohup bash /content/dev_runs.sh > /content/runs/dev_runs.log 2>&1 &"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
print("started")
