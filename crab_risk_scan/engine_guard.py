"""Guard process for one engine run (POSIX). Run as a script, never imported by CRAB.

    python -I -S engine_guard.py LINK_FD COMMAND...

The guard runs with CRAB's own environment, so the interpreter starts wherever CRAB does. The
scan holds the other end of the LINK_FD socket and first sends the engine's environment as one
JSON line. The guard starts COMMAND with that environment in a new process group, reaps it and
reports `X<returncode>` (or `E<errno>` when it cannot start) over the link. When the link
reaches end of file -- the scan asked to stop, or it exited by any route, SIGKILL and the OOM
killer included -- the guard kills the engine's process group. After a normal exit it also
kills what the engine left in its group, where os.waitid is available.

Standard library only: the guard must not import CRAB or anything from the scanned target.
"""
import errno
import json
import os
import signal
import subprocess
import sys
import threading
import time

ENV_LIMIT = 1024 * 1024


def read_environment(link):
    """The engine environment: one JSON object on one line. None if the scan let go first."""
    data = b""
    while b"\n" not in data:
        chunk = os.read(link, 65536)
        if not chunk or len(data) > ENV_LIMIT:
            return None
        data += chunk
    env = json.loads(data.split(b"\n", 1)[0])
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        return None
    return env


def main(argv):
    link, command = int(argv[1]), argv[2:]
    env = read_environment(link)
    if env is None:
        return
    lock = threading.Lock()
    state = {"engine": None, "stopped": False, "reaped": False}

    def report(message):
        try:
            os.write(link, message)
        except OSError:
            pass

    def watch():
        try:
            while os.read(link, 256):
                pass
        except OSError:
            pass
        with lock:
            state["stopped"] = True
            engine = state["engine"]
            if engine is not None and not state["reaped"]:
                try:
                    os.killpg(engine.pid, signal.SIGKILL)
                except OSError:
                    pass

    threading.Thread(target=watch, daemon=True).start()
    with lock:
        if state["stopped"]:
            return
        try:
            engine = subprocess.Popen(command, env=env, process_group=0)
        except OSError as exc:
            report(b"E%d\n" % (exc.errno or errno.ENOEXEC))
            return
        state["engine"] = engine
    if hasattr(os, "waitid"):
        # Wait without reaping: the zombie keeps the pid and the group id reserved, so the kill
        # below cannot reach a reused group.
        os.waitid(os.P_PID, engine.pid, os.WEXITED | os.WNOWAIT)
        with lock:
            try:
                os.killpg(engine.pid, signal.SIGKILL)
            except OSError:
                pass
            code = engine.wait()
            state["reaped"] = True
    else:
        while True:
            with lock:
                code = engine.poll()
                if code is not None:
                    state["reaped"] = True
                    break
            time.sleep(0.02)
    report(b"X%d\n" % code)


if __name__ == "__main__":
    try:
        main(sys.argv)
    finally:
        os._exit(0)
