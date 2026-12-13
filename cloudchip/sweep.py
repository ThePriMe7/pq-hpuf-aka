# Runs a plan in parallel; finished tasks are skipped on restart.
import argparse
import os as _os
_os.environ.setdefault("MKL_THREADING_LAYER", "SEQUENTIAL")
import importlib
import json
import os
import time
import traceback
from pathlib import Path


def _resolve(fn_path):
    module_name, fn_name = fn_path.split(":")
    return getattr(importlib.import_module(module_name), fn_name)


def _log_result(result, progress, prefix="", limit=600):
    lines = []

    def walk(v, path):
        if len(lines) >= limit:
            return
        if isinstance(v, dict):
            for k, x in v.items():
                if not str(k).startswith("_"):
                    walk(x, f"{path}.{k}" if path else str(k))
        elif isinstance(v, (bool, int, float, str)) and not (isinstance(v, str) and len(v) > 200):
            lines.append((path, v))

    walk(result, prefix)
    for path, v in lines:
        progress.log("result", path, value=v)


def _run_task(task, out_dir):
    from cloudchip import progress

    progress.TASK = task["id"]
    progress.log("task", "start", fn=task["fn"], kwargs=json.dumps(task.get("kwargs", {}), sort_keys=True), host=os.uname().nodename)
    t0 = time.time()
    record = {"id": task["id"], "fn": task["fn"], "kwargs": task.get("kwargs", {})}
    try:
        record["result"] = _resolve(task["fn"])(**record["kwargs"])
        record["ok"] = True
    except Exception:
        record["ok"] = False
        record["error"] = traceback.format_exc()
    record["elapsed_s"] = round(time.time() - t0, 3)
    if record["ok"]:
        _log_result(record["result"], progress)
    if not record["ok"]:
        print(record["error"], flush=True)
    progress.log("task", "end", ok=record["ok"], elapsed_s=record["elapsed_s"])
    (Path(out_dir) / "tasks" / f"{task['id']}.json").write_text(json.dumps(record))
    return record


def default_workers():
    return int(os.environ.get("SLURM_CPUS_PER_TASK", os.cpu_count() or 1))


def run_plan(tasks, out_dir, workers, timeout_s=None):
    import subprocess
    import sys

    timeout_s = timeout_s or int(os.environ.get("TASK_TIMEOUT_S", "5400"))
    out = Path(out_dir)
    (out / "tasks").mkdir(parents=True, exist_ok=True)
    (out / "specs").mkdir(parents=True, exist_ok=True)
    (out / "logs").mkdir(parents=True, exist_ok=True)
    host = os.uname().nodename
    done = {p.stem for p in (out / "tasks").glob("*.json") if json.loads(p.read_text()).get("ok")}
    pending = [t for t in tasks if t["id"] not in done]
    running = {}
    queue = list(pending)
    ran = 0
    while queue or running:
        while queue and len(running) < workers:
            t = queue.pop(0)
            spec = out / "specs" / f"{t['id']}.json"
            spec.write_text(json.dumps(t))
            logf = open(out / "logs" / f"{t['id']}.log", "w")
            env = dict(os.environ, PQ_TASK_ID=t["id"], PYTHONUNBUFFERED="1")
            proc = subprocess.Popen([sys.executable, "-m", "cloudchip.sweep", "--one", str(spec), "--out", str(out)],
                                    stdout=logf, stderr=subprocess.STDOUT, env=env)
            running[t["id"]] = (proc, time.time(), t, logf)
            print(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} START {t['id']} fn={t['fn']} host={host} log=logs/{t['id']}.log", flush=True)
        time.sleep(0.2)
        for tid in list(running):
            proc, t0, t, logf = running[tid]
            rc = proc.poll()
            if rc is None and time.time() - t0 < timeout_s:
                continue
            if rc is None:
                proc.kill()
                err = f"timeout after {timeout_s}s"
            else:
                err = (out / "logs" / f"{tid}.log").read_text(errors="replace")[-2000:] if rc else ""
            logf.close()
            del running[tid]
            print(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} END {tid} rc={rc} elapsed_s={time.time() - t0:.1f}{' ' + err.splitlines()[-1] if err else ''}", flush=True)
            ran += 1
            path = out / "tasks" / f"{tid}.json"
            if not path.exists():
                path.write_text(json.dumps({"id": tid, "fn": t["fn"], "kwargs": t.get("kwargs", {}), "ok": False,
                                            "error": f"rc={rc} {err}"}))
    all_records = [json.loads(p.read_text()) for p in sorted((out / "tasks").glob("*.json"))]
    with open(out / "summary.jsonl", "w") as f:
        for r in all_records:
            f.write(json.dumps(r) + "\n")
    failed = [r["id"] for r in all_records if not r["ok"]]
    return {"tasks": len(tasks), "ran": ran, "skipped_done": len(done), "failed": failed, "workers": workers}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan")
    parser.add_argument("--one")
    parser.add_argument("--out", required=True)
    parser.add_argument("--workers", type=int, default=0)
    args = parser.parse_args()
    if args.one:
        task = json.loads(Path(args.one).read_text())
        record = _run_task(task, args.out)
        raise SystemExit(0 if record["ok"] else 3)
    plan_fn = _resolve(args.plan)
    tasks = plan_fn()
    workers = args.workers or default_workers()
    t0 = time.time()
    status = run_plan(tasks, args.out, workers)
    status["elapsed_s"] = round(time.time() - t0, 1)
    Path(args.out, "status.json").write_text(json.dumps(status, indent=2))
    print(json.dumps(status))
    raise SystemExit(1 if status["failed"] else 0)


if __name__ == "__main__":
    main()
