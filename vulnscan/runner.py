"""Subprocess helper used by every CLI-based scanner."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

# ---- transparency: surface the exact backend command each scanner runs --------------
# Flags whose VALUE (the next argv item) is a secret and must be masked. Deliberately
# excludes ambiguous short flags like -u (URL in sqlmap/curl) and -p (ports in nmap).
_SECRET_VALUE_FLAGS = {"--password", "--pass", "--token", "--api-key", "--apikey",
                       "--auth-token", "--secret", "--access-key", "--secret-key"}
# argv items that are themselves secrets (tokens, long keys) or carry one inline.
_SECRET_TOKEN = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|gh[oprsu]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_\-]{20,}|eyJ[A-Za-z0-9_\-]{10,}\.)")
# "Header: value" or "key=value" where the key names a credential.
_SECRET_INLINE = re.compile(r"(?i)(authorization|cookie|token|api[-_]?key|password|secret|bearer)\s*[:=]\s*\S+")


def _redact_arg(prev: str, arg: str) -> str:
    if prev.lower() in _SECRET_VALUE_FLAGS:
        return "***"
    if _SECRET_TOKEN.search(arg):
        return _SECRET_TOKEN.sub("***", arg)
    if _SECRET_INLINE.search(arg):
        # keep the key name, mask the value after the separator
        return _SECRET_INLINE.sub(lambda m: re.sub(r"([:=]\s*)\S+$", r"\1***", m.group(0)), arg)
    return arg


def display_command(cmd: list[str]) -> str:
    """A copy-pasteable, secret-redacted rendering of a command's argv."""
    red = []
    prev = ""
    for a in cmd:
        red.append(_redact_arg(prev, str(a)))
        prev = str(a)
    return " ".join(shlex.quote(a) for a in red)


def record_action(text: str) -> None:
    """Report a backend action (a CLI command, or an HTTP request an in-process scanner makes)
    to whatever sink the current scan thread installed, so the UI can show what's running."""
    sink = getattr(threading.current_thread(), "cmd_sink", None)
    if sink is None or not text:
        return
    try:
        sink(str(text)[:300])
    except Exception:
        pass


def record_command(cmd: list[str]) -> None:
    """Report a command about to run to whatever sink the current scan thread installed."""
    record_action(display_command(cmd))


class ToolNotInstalled(Exception):
    pass


class ToolSkipped(Exception):
    """Raised by a scanner when it decides it has nothing to do."""


class ToolCancelled(Exception):
    """Raised when the user cancels the scan while a tool is running."""


def is_cancelled() -> bool:
    """A scan sets `cancel` on the thread running each tool (see pipeline). Scanners with their
    own Python wait-loops (ZAP, OpenVAS) call this so cancellation interrupts them too."""
    cb = getattr(threading.current_thread(), "cancel", None)
    try:
        return bool(cb and cb())
    except Exception:
        return False


def _terminate(proc: subprocess.Popen) -> None:
    """Kill the tool and all its children (it was started in its own process group)."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue


def which(binary: str) -> str | None:
    found = shutil.which(binary)
    if found:
        return found
    for extra in ("/opt/tools/bin", "/opt/tools/nikto/program", "/opt/tools/testssl"):
        p = Path(extra) / binary
        if p.exists():
            return str(p)
    return None


def require(binary: str) -> str:
    path = which(binary)
    if not path:
        raise ToolNotInstalled(f"'{binary}' is not installed (it is included in the Docker image)")
    return path


def run(cmd: list[str], timeout: int, cwd: Path | None = None, env: dict | None = None,
        ok_codes: tuple[int, ...] | None = (0,), poll: float = 2.0) -> subprocess.CompletedProcess:
    """Run a command without a shell, polling so it can be killed on timeout or user cancel.
    ok_codes=None accepts any exit code."""
    full_env = {**os.environ, **(env or {})}
    name = Path(cmd[0]).name
    record_command(cmd)  # make the exact backend command visible in the live log + report
    # Output goes to temp files (not pipes) so a chatty tool can never deadlock the poll loop.
    with tempfile.TemporaryFile("w+", errors="replace") as fout, tempfile.TemporaryFile("w+", errors="replace") as ferr:
        proc = subprocess.Popen(cmd, stdout=fout, stderr=ferr, cwd=cwd, env=full_env, start_new_session=True)
        start = time.time()
        while proc.poll() is None:
            time.sleep(poll)
            if is_cancelled():
                _terminate(proc)
                raise ToolCancelled(f"{name} cancelled by user")
            if time.time() - start > timeout:
                _terminate(proc)
                raise RuntimeError(f"{name} timed out after {timeout}s")
        fout.seek(0)
        ferr.seek(0)
        out, err = fout.read(), ferr.read()
    proc_result = subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    if ok_codes is not None and proc.returncode not in ok_codes:
        tail = (err or out or "").strip()[-800:]
        raise RuntimeError(f"{name} exited with {proc.returncode}: {tail}")
    return proc_result
