"""Guard process for one engine run (POSIX). Run as a script, never imported by CRAB.

    python -I -S engine_guard.py LINK_FD LC_CTYPE_MARKER COMMAND...

The scan holds the other end of the LINK_FD socket. The guard starts COMMAND in a new process
group, reaps it and reports `X<returncode>` (or `E<errno>` when it cannot start) over the link.
When the link reaches end of file -- the scan asked to stop, or it exited by any route,
SIGKILL and the OOM killer included -- the guard kills the engine's process group. After a
normal exit it also kills what the engine left in its group, where os.waitid is available.

Standard library only: the guard must not import CRAB or anything from the scanned target.
"""
import errno
import os
import signal
import subprocess
import sys
import threading
import time


def engine_environment(marker):
    """Undo the guard's own PEP 538 locale coercion, which -I does not prevent."""
    env = dict(os.environ)
    if marker == "-":
        env.pop("LC_CTYPE", None)
    else:
        env["LC_CTYPE"] = marker[1:]
    return env


def main(argv):
    link, marker, command = int(argv[1]), argv[2], argv[3:]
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
            engine = subprocess.Popen(command, env=engine_environment(marker), process_group=0)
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
