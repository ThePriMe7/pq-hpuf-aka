# Log helpers.
import os
import sys
import time

TASK = os.environ.get("PQ_TASK_ID", "-")


def _fmt(v):
    if isinstance(v, float):
        return f"{v:.6g}"
    if isinstance(v, bytes):
        return v.hex()[:16] + ("..." if len(v) > 8 else "")
    return str(v)


def log(stage, msg="", **kv):
    fields = " ".join(f"{k}={_fmt(v)}" for k, v in kv.items())
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} [{TASK}] [{stage}] {msg} {fields}".rstrip(), file=sys.stdout, flush=True)


def calc(stage, name, formula, value, **inputs):
    log(stage, f"{name} = {formula}", **inputs, result=value)
    return value


def trace(stage, msg="", **kv):
    if os.environ.get("PQ_TRACE") == "1":
        log(stage, msg, **kv)
