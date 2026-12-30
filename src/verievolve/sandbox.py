from __future__ import annotations

import logging
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

from verievolve.config import VALID_SANDBOX_DRIVERS, SandboxSettings

_SIGXCPU_NUM: int = getattr(signal, "SIGXCPU", 24)
_SIGALRM_NUM: int = getattr(signal, "SIGALRM", 14)
_SIGKILL_NUM: int = getattr(signal, "SIGKILL", 9)
_EXPLICIT_TIMEOUT_RETURNCODES: frozenset[int] = frozenset({
    -_SIGXCPU_NUM,
    128 + _SIGXCPU_NUM,
    -_SIGALRM_NUM,
    128 + _SIGALRM_NUM,
})
_KILL_RETURNCODES: frozenset[int] = frozenset({-_SIGKILL_NUM, 128 + _SIGKILL_NUM})
_LOGGER = logging.getLogger(__name__)


def _is_timeout_returncode(returncode: int, elapsed_sec: float, timeout_sec: float, stderr: str) -> bool:
    if returncode in _EXPLICIT_TIMEOUT_RETURNCODES:
        return True
    return returncode in _KILL_RETURNCODES and not stderr.strip() and elapsed_sec >= timeout_sec * 0.8


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    """Terminates the child process and any POSIX process-group descendants cleanly."""
    killpg = getattr(os, "killpg", None)
    try:
        if os.name == "posix" and killpg is not None:
            killpg(proc.pid, _SIGKILL_NUM)
        else:
            proc.kill()
    except ProcessLookupError:
        return
    except OSError as exc:
        _LOGGER.debug("Process-group termination fell back to proc.kill(): %s", exc)
        try:
            proc.kill()
        except ProcessLookupError:
            return
        except OSError as kill_exc:
            _LOGGER.debug("Fallback proc.kill() failed for pid %s: %s", proc.pid, kill_exc)


@dataclass(frozen=True)
class RawSandboxResult:
    timed_out: bool
    returncode: int
    stdout: str
    stderr: str
    driver_name: str


class SandboxDriver(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def execute_worker(self, worker_script: str, stdin_json: str) -> RawSandboxResult:
        raise NotImplementedError


class SubprocessSandboxDriver(SandboxDriver):
    def __init__(self, settings: SandboxSettings) -> None:
        self.settings = settings
        # Windows requires SYSTEMROOT/WINDIR for Python CryptoAPI initialization (`secrets`/`random`)
        self._minimal_env: dict[str, str] = {}
        if sys.platform == "win32":
            for key in ("SYSTEMROOT", "WINDIR"):
                val = os.environ.get(key)
                if val:
                    self._minimal_env[key] = val

    @property
    def name(self) -> str:
        return "isolated-subprocess"

    def execute_worker(self, worker_script: str, stdin_json: str) -> RawSandboxResult:
        cmd = [sys.executable, "-I", "-B", "-c", worker_script]
        t0 = time.monotonic()

        # When tests patch subprocess.run directly, honor subprocess.run cleanly; otherwise use
        # process-group isolated Popen on POSIX so no descendant process can survive timeout.
        if os.name == "posix" and subprocess.run.__module__ == "subprocess":
            with subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=self._minimal_env,
                start_new_session=True,
            ) as proc:
                try:
                    stdout, stderr = proc.communicate(
                        input=stdin_json, timeout=self.settings.timeout_sec
                    )
                    elapsed = time.monotonic() - t0
                    rc = proc.returncode if proc.returncode is not None else -1
                    if _is_timeout_returncode(rc, elapsed, self.settings.timeout_sec, stderr):
                        return RawSandboxResult(
                            timed_out=True,
                            returncode=rc,
                            stdout="",
                            stderr=f"Exceeded {self.settings.timeout_sec}s execution timeout.",
                            driver_name=self.name,
                        )
                    return RawSandboxResult(
                        timed_out=False,
                        returncode=rc,
                        stdout=stdout,
                        stderr=stderr,
                        driver_name=self.name,
                    )
                except subprocess.TimeoutExpired:
                    _terminate_process_group(proc)
                    try:
                        proc.communicate(timeout=2.0)
                    except (OSError, subprocess.SubprocessError) as exc:
                        _LOGGER.debug("Timed-out sandbox drain interrupted: %s", exc)
                    return RawSandboxResult(
                        timed_out=True,
                        returncode=-9,
                        stdout="",
                        stderr=f"Exceeded {self.settings.timeout_sec}s execution timeout.",
                        driver_name=self.name,
                    )

        try:
            completed = subprocess.run(
                cmd,
                input=stdin_json,
                text=True,
                capture_output=True,
                timeout=self.settings.timeout_sec,
                env=self._minimal_env,
                check=False,
            )
            elapsed = time.monotonic() - t0
            if _is_timeout_returncode(
                completed.returncode, elapsed, self.settings.timeout_sec, completed.stderr
            ):
                return RawSandboxResult(
                    timed_out=True,
                    returncode=completed.returncode,
                    stdout="",
                    stderr=f"Exceeded {self.settings.timeout_sec}s execution timeout.",
                    driver_name=self.name,
                )
            return RawSandboxResult(
                timed_out=False,
                returncode=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
                driver_name=self.name,
            )
        except subprocess.TimeoutExpired:
            return RawSandboxResult(
                timed_out=True,
                returncode=-9,
                stdout="",
                stderr=f"Exceeded {self.settings.timeout_sec}s execution timeout.",
                driver_name=self.name,
            )


class RootlessContainerDriver(SandboxDriver):
    def __init__(self, engine_binary: str, settings: SandboxSettings) -> None:
        self.engine_binary = engine_binary
        self.settings = settings

    @property
    def name(self) -> str:
        rt = f"+{self.settings.container_runtime}" if self.settings.container_runtime else ""
        return f"container:{self.engine_binary}{rt}"

    def execute_worker(self, worker_script: str, stdin_json: str) -> RawSandboxResult:
        container_name = f"verievolve-{secrets.token_hex(6)}"
        cmd = [
            self.engine_binary,
            "run",
            "--rm",
            "-i",
            "--name",
            container_name,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=32",
            f"--memory={self.settings.memory_limit_mb}m",
            f"--cpus={self.settings.cpu_limit}",
            "--user=65534:65534",
        ]
        if self.settings.container_runtime:
            cmd.append(f"--runtime={self.settings.container_runtime}")
        cmd.extend([
            self.settings.container_image,
            "python3",
            "-I",
            "-B",
            "-c",
            worker_script,
        ])
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_json,
                text=True,
                capture_output=True,
                timeout=self.settings.timeout_sec + 4.0,
                check=False,
            )
            elapsed = time.monotonic() - t0
            if _is_timeout_returncode(proc.returncode, elapsed, self.settings.timeout_sec, proc.stderr):
                return RawSandboxResult(
                    timed_out=True,
                    returncode=proc.returncode,
                    stdout="",
                    stderr=f"Container exceeded {self.settings.timeout_sec}s timeout.",
                    driver_name=self.name,
                )
            return RawSandboxResult(
                timed_out=False,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                driver_name=self.name,
            )
        except subprocess.TimeoutExpired:
            try:
                subprocess.run(
                    [self.engine_binary, "rm", "-f", container_name],
                    capture_output=True,
                    timeout=5.0,
                    text=True,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                _LOGGER.debug("Container cleanup failed for %s: %s", container_name, exc)
            return RawSandboxResult(
                timed_out=True,
                returncode=-9,
                stdout="",
                stderr=f"Container exceeded {self.settings.timeout_sec}s timeout.",
                driver_name=self.name,
            )


def _probe_container_engine() -> str | None:
    for binary in ("podman", "docker"):
        resolved = shutil.which(binary)
        if not resolved:
            continue
        try:
            probe = subprocess.run(
                [resolved, "info", "--format", "{{.OSType}}"],
                capture_output=True,
                timeout=2.5,
                text=True,
                check=False,
            )
            # Linux-hardened container flags (--cap-drop=ALL, --read-only, --pids-limit,
            # --user=65534:65534, python:3.12-slim) require a Linux container engine.
            if probe.returncode == 0 and probe.stdout.strip().lower() == "linux":
                return binary
        except (OSError, subprocess.SubprocessError) as exc:
            _LOGGER.debug("Container probe skipped for %s: %s", binary, exc)
            continue
    return None


def create_sandbox_driver(settings: SandboxSettings) -> SandboxDriver:
    mode = settings.driver.lower()
    if mode not in VALID_SANDBOX_DRIVERS:
        raise ValueError(
            f"Unknown sandbox driver {settings.driver!r}. "
            f"Expected one of {sorted(VALID_SANDBOX_DRIVERS)}."
        )

    if mode == "container":
        engine = _probe_container_engine()
        if not engine:
            raise RuntimeError(
                "Sandbox policy requested container isolation, but neither podman nor docker Linux daemon is reachable."
            )
        return RootlessContainerDriver(engine, settings)

    if mode == "auto":
        engine = _probe_container_engine()
        if engine:
            return RootlessContainerDriver(engine, settings)
        if settings.require_container:
            raise RuntimeError(
                "require_container=true is set in policy, and no Linux container runtime was detected."
            )
        return SubprocessSandboxDriver(settings)

    if settings.require_container:
        raise RuntimeError("Cannot use subprocess sandbox driver when require_container=true.")
    return SubprocessSandboxDriver(settings)
