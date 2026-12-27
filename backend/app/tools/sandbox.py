"""Restricted execution of build/test/app commands for repair verification.

Two backends:
* DockerSandbox  - the intended production backend: `--network none`, memory/CPU/pids limits, read-only root,
  all capabilities dropped, only the disposable workspace mounted, no Docker socket, no host environment.
  NOT exercised in the Phase 5 test run (Docker is not installed on the development machine); only its command
  construction is unit-tested.
* ProcessSandbox - local fallback, refused unless REPAIR_ALLOW_UNISOLATED=true. Enforces wall-clock timeout, output
  cap, memory + process-count + CPU limits (Windows Job Object; POSIX rlimits), a scrubbed environment and a
  disposable working directory. It CANNOT block network access or host file reads by the child: its report says so.

Commands are never free-form strings: `validate_argv` accepts only a few `npm`/`node` shapes, and the repair model
never supplies commands.
"""

from __future__ import annotations

import http.client
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from app.repair.models import CommandResult, HttpCheck, ProbeResult


class SandboxUnavailable(RuntimeError):
    pass


class CommandRejected(ValueError):
    pass


@dataclass(frozen=True)
class SandboxLimits:
    timeout_seconds: int = 120
    memory_mb: int = 1024
    cpu_percent: int = 50
    max_processes: int = 64
    output_limit_bytes: int = 200_000

    @classmethod
    def from_settings(cls, s) -> SandboxLimits:  # noqa: ANN001
        return cls(
            s.repair_cmd_timeout_seconds,
            s.repair_memory_mb,
            s.repair_cpu_percent,
            s.repair_max_processes,
            s.repair_output_limit_bytes,
        )


# --------------------------------------------------------------------------- command allowlist
_SCRIPTS = {"build", "test", "start", "lint", "typecheck"}
_REL = re.compile(r"^[A-Za-z0-9_@./-]+$")


def _safe_rel(workspace: Path, rel: str) -> str:
    if not _REL.match(rel) or rel.startswith("-"):
        raise CommandRejected(f"unsafe path argument {rel!r}")
    n = posixpath.normpath(rel)
    if n.startswith("..") or n.startswith("/"):
        raise CommandRejected(f"path escapes workspace: {rel!r}")
    p = (workspace / n).resolve()
    if workspace.resolve() not in p.parents:
        raise CommandRejected(f"path escapes workspace: {rel!r}")
    return n


def validate_argv(argv: list[str], workspace: Path) -> list[str]:
    """Return the normalized argv or raise CommandRejected. Only these shapes exist."""
    if not argv or not all(isinstance(a, str) for a in argv):
        raise CommandRejected("empty command")
    prog, args = argv[0], argv[1:]
    if prog == "npm":
        if args == ["ci", "--ignore-scripts"] or args == ["ci", "--ignore-scripts", "--no-audit", "--no-fund"]:
            return ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
        if args in (["test"], ["start"]):
            return ["npm", *args]
        if len(args) == 2 and args[0] == "run" and args[1] in _SCRIPTS:
            return ["npm", "run", args[1]]
        raise CommandRejected(f"npm command not allowed: {argv}")
    if prog == "node":
        if len(args) == 2 and args[0] in ("--check", "--test"):
            return ["node", args[0], _safe_rel(workspace, args[1])]
        if len(args) == 1 and args[0].endswith((".js", ".mjs", ".cjs")):
            return ["node", _safe_rel(workspace, args[0])]
        raise CommandRejected(f"node command not allowed: {argv}")
    raise CommandRejected(f"program not allowed: {prog!r}")


# --------------------------------------------------------------------------- shared helpers
def _node_dir() -> Path:
    n = shutil.which("node")
    if not n:
        raise SandboxUnavailable("node is not installed")
    return Path(n).resolve().parent


def _resolve_program(argv: list[str]) -> list[str]:
    nd = _node_dir()
    node_exe = str(nd / ("node.exe" if os.name == "nt" else "node"))
    if argv[0] == "node":
        return [node_exe, *argv[1:]]
    cli = nd / "node_modules" / "npm" / "bin" / "npm-cli.js"
    if not cli.exists():  # POSIX layouts
        cli = nd.parent / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
    if cli.exists():
        return [node_exe, str(cli), *argv[1:]]
    exe = shutil.which("npm")
    if not exe:
        raise SandboxUnavailable("npm is not installed")
    return [exe, *argv[1:]]


class _Tail:
    """Bounded stream reader (keeps head+tail so huge output cannot exhaust memory)."""

    def __init__(self, stream, limit: int) -> None:  # noqa: ANN001
        self.limit, self.buf, self.total = limit, bytearray(), 0
        self.t = threading.Thread(target=self._pump, args=(stream,), daemon=True)
        self.t.start()

    def _pump(self, stream) -> None:  # noqa: ANN001
        try:
            while chunk := stream.read(4096):
                self.total += len(chunk)
                self.buf += chunk
                if len(self.buf) > self.limit:
                    del self.buf[: len(self.buf) - self.limit]
        except (OSError, ValueError):
            pass

    def text(self) -> str:
        self.t.join(timeout=2)
        return bytes(self.buf).decode("utf-8", "replace")


# --------------------------------------------------------------------------- Windows job object
class _Job:
    """Windows Job Object: memory, process-count, CPU hard-cap and kill-on-close."""

    def __init__(self, limits: SandboxLimits) -> None:
        import ctypes
        from ctypes import wintypes as wt

        self.ct, self.wt = ctypes, wt
        k = self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.restype = wt.HANDLE
        k.OpenProcess.restype = wt.HANDLE
        k.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
        k.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
        k.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
        k.CloseHandle.argtypes = [wt.HANDLE]
        self.h = k.CreateJobObjectW(None, None)
        if not self.h:
            raise SandboxUnavailable("CreateJobObject failed")

        class BASIC(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD),
            ]

        class IOC(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in (
                "ro", "wo", "oo", "rt", "wt", "ot")]

        class EXT(ctypes.Structure):
            _fields_ = [
                ("Basic", BASIC), ("Io", IOC), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = EXT()
        info.Basic.LimitFlags = 0x8 | 0x100 | 0x200 | 0x2000  # active procs, process mem, job mem, kill on close
        info.Basic.ActiveProcessLimit = limits.max_processes
        info.ProcessMemoryLimit = info.JobMemoryLimit = limits.memory_mb * 1024 * 1024
        if not k.SetInformationJobObject(self.h, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise SandboxUnavailable(f"SetInformationJobObject failed ({ctypes.get_last_error()})")
        self.cpu_cap = False

        class CPU(ctypes.Structure):
            _fields_ = [("ControlFlags", wt.DWORD), ("CpuRate", wt.DWORD)]

        cpu = CPU(0x1 | 0x4, max(1, min(100, limits.cpu_percent)) * 100)  # enable | hard cap
        self.cpu_cap = bool(k.SetInformationJobObject(self.h, 15, ctypes.byref(cpu), ctypes.sizeof(cpu)))

    def assign(self, pid: int) -> None:
        ph = self.k32.OpenProcess(0x1F0FFF, False, pid)
        if not ph or not self.k32.AssignProcessToJobObject(self.h, ph):
            raise SandboxUnavailable("could not place the process in the job object")
        self.k32.CloseHandle(ph)

    def kill(self) -> None:
        if self.h:
            self.k32.TerminateJobObject(self.h, 1)

    def close(self) -> None:
        if self.h:
            self.kill()
            self.k32.CloseHandle(self.h)
            self.h = None


class AppHandle(Protocol):
    port: int

    def alive(self) -> bool: ...
    def logs(self) -> str: ...
    def stop(self) -> None: ...


class Sandbox(Protocol):
    name: str

    def describe(self) -> dict[str, Any]: ...
    def run(self, argv: list[str], cwd: Path, *, network: bool = False, timeout: int | None = None) -> CommandResult: ...
    def start_app(self, argv: list[str], cwd: Path, port: int) -> AppHandle: ...
    def probe(self, app: AppHandle, check: HttpCheck, timeout: float = 5.0) -> ProbeResult: ...


def free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


_HOLLOW = {"", "{}", "[]", "null", '""', "ok", "true", "false", "0", "undefined", "none", "success", "done", "{ }", "[ ]"}


def is_hollow_body(body: str) -> bool:
    """True for a body that carries no content: empty, whitespace, or a bare placeholder such as {} [] null ok true."""
    t = " ".join(body.split()).strip().lower().strip(".")
    if t in _HOLLOW:
        return True
    import json

    try:
        v = json.loads(t)
    except ValueError:
        return False
    return v in ({}, [], None, "", 0, False, True) or (isinstance(v, dict) and all(x in (None, "", [], {}) for x in v.values()))


def http_probe(port: int, check: HttpCheck, timeout: float) -> ProbeResult:
    """Loopback-only probe: host is fixed to 127.0.0.1, only GET/HEAD, path validated by the model."""
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.request(check.method, check.path, headers={"Connection": "close", "User-Agent": "autofix-verifier"})
        r = conn.getresponse()
        body = r.read(200_000).decode("utf-8", "replace") if check.method == "GET" else ""
        conn.close()
    except (OSError, http.client.HTTPException) as exc:
        return ProbeResult(path=check.path, status=None, ok=False, detail=f"no response: {type(exc).__name__}")
    ok = (r.status in check.expect_status) if check.expect_status else r.status < 400
    detail = []
    if check.body_contains is not None and check.body_contains not in body:
        ok = False
        detail.append(f"body lacks {check.body_contains!r}")
    if check.body_not_contains is not None and check.body_not_contains in body:
        ok = False
        detail.append(f"body contains forbidden {check.body_not_contains!r}")
    hollow = bool(
        ok
        and check.method == "GET"
        and r.status != 204
        and check.body_contains is None
        and not check.expect_status
        and not check.allow_empty
        and is_hollow_body(body)
    )
    return ProbeResult(path=check.path, status=r.status, ok=ok, detail="; ".join(detail) or f"HTTP {r.status}", hollow=hollow)


# --------------------------------------------------------------------------- process backend
class _ProcApp:
    def __init__(self, proc: subprocess.Popen, job: Any, port: int, out: _Tail, err: _Tail, home: str) -> None:
        self.proc, self.job, self.port, self._out, self._err, self._home = proc, job, port, out, err, home

    def alive(self) -> bool:
        return self.proc.poll() is None

    def logs(self) -> str:
        return (self._out.text() + "\n" + self._err.text()).strip()[-4000:]

    def stop(self) -> None:
        _kill(self.proc, self.job)
        shutil.rmtree(self._home, ignore_errors=True)


def _kill(proc: subprocess.Popen, job: Any) -> None:
    try:
        if job is not None:
            job.close()
        elif proc.poll() is None:
            import signal

            os.killpg(proc.pid, signal.SIGKILL)  # type: ignore[attr-defined]
    except (OSError, ProcessLookupError):
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


class ProcessSandbox:
    name = "process"

    def __init__(self, limits: SandboxLimits, npm_cache: Path | None = None) -> None:
        self.limits = limits
        self.npm_cache = npm_cache
        self.cpu_cap_enforced: bool | None = None

    def describe(self) -> dict[str, Any]:
        win = os.name == "nt"
        return {
            "backend": "process",
            "isolated": False,
            "network_isolation": "NOT ENFORCED (soft: proxy env vars only)",
            "host_filesystem_isolation": "NOT ENFORCED (cwd is a disposable workspace; child can still read host files)",
            "environment": "scrubbed (no host env vars, fresh HOME/TEMP)",
            "limits": {
                "timeout_seconds": self.limits.timeout_seconds,
                "memory_mb": self.limits.memory_mb if win else "rlimit(AS)",
                "max_processes": self.limits.max_processes,
                "cpu_percent_hard_cap": (self.limits.cpu_percent if self.cpu_cap_enforced else "not enforced") if win else "rlimit(CPU)",
                "output_limit_bytes": self.limits.output_limit_bytes,
            },
            "mechanism": "windows job object" if win else "posix rlimits + process group",
        }

    # ---- environment
    def _env(self, port: int | None, network: bool, home: str) -> dict[str, str]:
        nd = str(_node_dir())
        env = {
            "PATH": os.pathsep.join([nd, os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")])
            if os.name == "nt"
            else os.pathsep.join([nd, "/usr/bin", "/bin"]),
            "HOME": home, "USERPROFILE": home, "TEMP": home, "TMP": home, "TMPDIR": home,
            "CI": "1", "NODE_ENV": "test", "NO_UPDATE_NOTIFIER": "1", "npm_config_update_notifier": "false",
            "npm_config_fund": "false", "npm_config_audit": "false",
        }
        if os.name == "nt":
            for k in ("SystemRoot", "ComSpec", "PATHEXT"):
                if k in os.environ:
                    env[k] = os.environ[k]
        if network and self.npm_cache:
            env["npm_config_cache"] = str(self.npm_cache)
        else:
            env["npm_config_cache"] = os.path.join(home, ".npm")
            env.update({"HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
                        "NO_PROXY": "127.0.0.1,localhost", "npm_config_offline": "true"})
        if port:
            env["PORT"] = str(port)
        return env

    def _popen(self, argv, cwd: Path, env: dict, stdout, stderr):  # noqa: ANN001, ANN202
        full = _resolve_program(argv)
        job = None
        kw: dict[str, Any] = {}
        if sys.platform == "win32":
            job = _Job(self.limits)
            self.cpu_cap_enforced = job.cpu_cap
            kw["creationflags"] = 0x08000000 | 0x00000200  # no window | new process group
        else:
            import resource

            lim = self.limits

            def pre() -> None:  # pragma: no cover - POSIX only
                os.setsid()
                mem = lim.memory_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
                resource.setrlimit(resource.RLIMIT_NPROC, (lim.max_processes, lim.max_processes))
                resource.setrlimit(resource.RLIMIT_CPU, (lim.timeout_seconds * 2, lim.timeout_seconds * 2))

            kw["preexec_fn"] = pre
        proc = subprocess.Popen(
            full, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, shell=False, **kw
        )
        if job is not None:
            try:
                job.assign(proc.pid)
            except SandboxUnavailable:
                proc.kill()
                raise
        return proc, job

    # ---- API
    def run(self, argv: list[str], cwd: Path, *, network: bool = False, timeout: int | None = None) -> CommandResult:
        argv = validate_argv(argv, cwd)
        timeout = timeout or self.limits.timeout_seconds
        home = tempfile.mkdtemp(prefix="autofix-sbx-")
        t0 = time.monotonic()
        proc = job = None
        try:
            proc, job = self._popen(argv, cwd, self._env(None, network, home), subprocess.PIPE, subprocess.PIPE)
            out = _Tail(proc.stdout, self.limits.output_limit_bytes)
            err = _Tail(proc.stderr, self.limits.output_limit_bytes)
            timed_out, reason = False, None
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out, reason = True, f"killed: exceeded {timeout}s wall-clock limit"
                _kill(proc, job)
            code = proc.returncode
            if os.name == "nt" and code not in (0, None) and "out of memory" in (out.text() + err.text()).lower():
                reason = "memory limit likely exceeded"
            return CommandResult(
                argv=argv, exit_code=None if timed_out else code, timed_out=timed_out,
                seconds=round(time.monotonic() - t0, 2), stdout_tail=out.text()[-6000:],
                stderr_tail=err.text()[-3000:], killed_reason=reason,
            )
        finally:
            if proc is not None and job is not None:
                job.close()
            shutil.rmtree(home, ignore_errors=True)

    def start_app(self, argv: list[str], cwd: Path, port: int) -> AppHandle:
        argv = validate_argv(argv, cwd)
        home = tempfile.mkdtemp(prefix="autofix-sbx-")
        proc, job = self._popen(argv, cwd, self._env(port, False, home), subprocess.PIPE, subprocess.PIPE)
        return _ProcApp(proc, job, port, _Tail(proc.stdout, 50_000), _Tail(proc.stderr, 50_000), home)

    def probe(self, app: AppHandle, check: HttpCheck, timeout: float = 5.0) -> ProbeResult:
        return http_probe(app.port, check, timeout)


# --------------------------------------------------------------------------- docker backend
def docker_run_args(
    image: str, workspace: Path, argv: list[str], limits: SandboxLimits, *, network: bool, name: str | None = None,
    detach: bool = False, port: int | None = None,
) -> list[str]:
    """Build the `docker run` command. Pure function so that the security-relevant flags are unit-tested."""
    a = ["docker", "run", "--rm"]
    if detach:
        a += ["-d"]
    if name:
        a += ["--name", name]
    a += [
        "--network", "bridge" if network else "none",
        "--memory", f"{limits.memory_mb}m", "--memory-swap", f"{limits.memory_mb}m",
        "--cpus", f"{max(0.1, limits.cpu_percent / 100):.2f}", "--pids-limit", str(limits.max_processes),
        "--read-only", "--tmpfs", "/tmp:rw,size=256m",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "1000:1000", "--ulimit", f"fsize={limits.output_limit_bytes * 50}",
        "-v", f"{workspace.resolve()}:/work:rw", "-w", "/work",
        "-e", "CI=1", "-e", "NODE_ENV=test", "-e", "HOME=/tmp", "-e", "npm_config_cache=/tmp/.npm",
    ]
    if port:
        a += ["-e", f"PORT={port}"]
    return [*a, image, *argv]


class _DockerApp:
    def __init__(self, cid: str, port: int, name: str) -> None:
        self.cid, self.port, self.name = cid, port, name

    def alive(self) -> bool:
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self.name], capture_output=True, text=True)
        return r.stdout.strip() == "true"

    def logs(self) -> str:
        r = subprocess.run(["docker", "logs", "--tail", "60", self.name], capture_output=True, text=True)
        return (r.stdout + r.stderr)[-4000:]

    def stop(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


_PROBE_JS = (
    "const [m,p,port]=process.argv.slice(1);fetch('http://127.0.0.1:'+port+p,{method:m}).then(async r=>{"
    "const b=m==='GET'?(await r.text()).slice(0,100000):'';console.log(JSON.stringify({s:r.status,b}))})"
    ".catch(e=>console.log(JSON.stringify({s:null,b:String(e)})))"
)


class DockerSandbox:
    name = "docker"

    def __init__(self, limits: SandboxLimits, image: str) -> None:
        self.limits, self.image = limits, image

    @staticmethod
    def available() -> bool:
        if not shutil.which("docker"):
            return False
        try:
            return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "docker", "isolated": True, "network_isolation": "--network none (install stage excepted)",
            "host_filesystem_isolation": "only the disposable workspace is mounted; read-only root; no docker socket",
            "limits": {"timeout_seconds": self.limits.timeout_seconds, "memory_mb": self.limits.memory_mb,
                       "cpus": self.limits.cpu_percent / 100, "pids": self.limits.max_processes},
            "image": self.image, "note": "Phase 5 tests did not run against a Docker daemon",
        }

    def run(self, argv: list[str], cwd: Path, *, network: bool = False, timeout: int | None = None) -> CommandResult:
        argv = validate_argv(argv, cwd)
        timeout = timeout or self.limits.timeout_seconds
        name = f"autofix-{os.getpid()}-{int(time.time() * 1000)}"
        cmd = docker_run_args(self.image, cwd, argv, self.limits, network=network, name=name)
        t0 = time.monotonic()
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True, errors="replace")
            return CommandResult(argv=argv, exit_code=r.returncode, seconds=round(time.monotonic() - t0, 2),
                                 stdout_tail=r.stdout[-6000:], stderr_tail=r.stderr[-3000:])
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            return CommandResult(argv=argv, exit_code=None, timed_out=True, seconds=round(time.monotonic() - t0, 2),
                                 killed_reason=f"killed: exceeded {timeout}s wall-clock limit")

    def start_app(self, argv: list[str], cwd: Path, port: int) -> AppHandle:
        argv = validate_argv(argv, cwd)
        name = f"autofix-app-{os.getpid()}-{int(time.time() * 1000)}"
        r = subprocess.run(
            docker_run_args(self.image, cwd, argv, self.limits, network=False, name=name, detach=True, port=port),
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise SandboxUnavailable(f"docker run failed: {r.stderr[-300:]}")
        return _DockerApp(r.stdout.strip(), port, name)

    def probe(self, app: AppHandle, check: HttpCheck, timeout: float = 5.0) -> ProbeResult:
        import json

        a = app  # type: Any
        try:
            r = subprocess.run(["docker", "exec", a.name, "node", "-e", _PROBE_JS, check.method, check.path, str(a.port)],
                               capture_output=True, text=True, timeout=timeout + 5)
            d = json.loads(r.stdout.strip().splitlines()[-1])
        except (OSError, subprocess.TimeoutExpired, ValueError, IndexError):
            return ProbeResult(path=check.path, status=None, ok=False, detail="no response")
        status, body = d.get("s"), d.get("b", "")
        if status is None:
            return ProbeResult(path=check.path, status=None, ok=False, detail=f"no response: {body[:80]}")
        ok = (status in check.expect_status) if check.expect_status else status < 400
        if check.body_contains is not None and check.body_contains not in body:
            ok = False
        if check.body_not_contains is not None and check.body_not_contains in body:
            ok = False
        return ProbeResult(path=check.path, status=status, ok=ok, detail=f"HTTP {status}")


def select_sandbox(settings, npm_cache: Path | None = None) -> Sandbox:  # noqa: ANN001
    limits = SandboxLimits.from_settings(settings)
    mode = (settings.repair_backend or "auto").lower()
    if mode in ("auto", "docker") and DockerSandbox.available():
        return DockerSandbox(limits, settings.repair_docker_image)
    if mode == "docker":
        raise SandboxUnavailable("REPAIR_BACKEND=docker but Docker is not available")
    if not settings.repair_allow_unisolated:
        raise SandboxUnavailable(
            "no isolated sandbox available (Docker not found) and REPAIR_ALLOW_UNISOLATED is not enabled. "
            "Install Docker, or explicitly accept the weaker process sandbox for development."
        )
    return ProcessSandbox(limits, npm_cache)


__all__ = [
    "CommandRejected", "DockerSandbox", "ProcessSandbox", "Sandbox", "SandboxLimits", "SandboxUnavailable",
    "docker_run_args", "free_port", "http_probe", "select_sandbox", "validate_argv",
]
