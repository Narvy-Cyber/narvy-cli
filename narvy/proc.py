"""Run external tools so that nothing outlives narvy."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import List, Optional

_POSIX = os.name == "posix"

_live = set()
_stopping = threading.Event()
_interrupted_at: Optional[float] = None
_main_starting = False  # inside Popen(): raising there would lose the child
# Seconds in which a second Ctrl-C does not cut the clean-up short.
_REPEAT_S = 10.0


def stopping() -> bool:
    return _stopping.is_set()


def stop_all() -> None:
    """Tools started from worker threads never see an interrupt."""
    _stopping.set()
    threads = [threading.Thread(target=_kill_tree, args=(p,)) for p in list(_live)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _kill_tree(proc: subprocess.Popen) -> None:
    if not _POSIX:
        if proc.poll() is None:
            proc.kill()
    else:
        # The leader can exit while its workers keep running: wait on the group.
        pgid = proc.pid
        try:
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            proc.poll()
            if not _group_alive(pgid):
                break
            time.sleep(0.05)
        else:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def run_tree(cmd: List[str], timeout: Optional[float] = None, check: bool = False,
             **kwargs) -> subprocess.CompletedProcess:
    """subprocess.run that kills the whole process group on abort."""
    kwargs.setdefault("stdout", subprocess.PIPE)
    kwargs.setdefault("stderr", subprocess.PIPE)
    kwargs.setdefault("text", True)
    if kwargs.get("text"):
        # The Windows default (cp1252) fails on UTF-8 output.
        kwargs.setdefault("encoding", "utf-8")
        kwargs.setdefault("errors", "replace")
    if _POSIX and "preexec_fn" not in kwargs:
        kwargs["start_new_session"] = True
    elif _POSIX:
        inner = kwargs.pop("preexec_fn")

        def _preexec(inner=inner):
            os.setsid()
            inner()
        kwargs["preexec_fn"] = _preexec
    global _main_starting
    is_main = threading.current_thread() is threading.main_thread()
    if _stopping.is_set():
        raise KeyboardInterrupt()
    if is_main:
        _main_starting = True
    try:
        tmp = tempfile.mkdtemp(prefix="narvy-tool-")
        kwargs["env"] = dict(kwargs.get("env") or os.environ, TMPDIR=tmp, TEMP=tmp, TMP=tmp)
        try:
            proc = subprocess.Popen(cmd, **kwargs)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        _live.add(proc)
    finally:
        if is_main:
            _main_starting = False
    try:
        if _stopping.is_set():  # stop_all ran meanwhile
            raise KeyboardInterrupt()
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        raise subprocess.TimeoutExpired(cmd, timeout)
    except BaseException:
        _kill_tree(proc)
        raise
    finally:
        _live.discard(proc)
        shutil.rmtree(tmp, ignore_errors=True)
    if check and proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, cmd, output=out, stderr=err)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def install_termination_handlers() -> None:
    def _raise(signum, frame):
        global _interrupted_at
        now = time.monotonic()
        if _interrupted_at is not None and now - _interrupted_at < _REPEAT_S:
            return
        _interrupted_at = now
        # Before the raise: a thread pool waits for its workers.
        _stopping.set()
        threading.Thread(target=stop_all, daemon=True).start()
        if not _main_starting:  # else run_tree raises it
            raise KeyboardInterrupt()
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None or signal.getsignal(sig) is signal.SIG_IGN:  # nohup
            continue
        try:
            signal.signal(sig, _raise)
        except (ValueError, OSError):
            pass
