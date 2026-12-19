from __future__ import annotations

import os
import shutil
import subprocess
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass

from verievolve.config import SandboxSettings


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

    @property
    def name(self) -> str:
        return "isolated-subprocess"

    def execute_worker(self, worker_script: str, stdin_json: str) -> RawSandboxResult:
        # Windows requires SYSTEMROOT/WINDIR for Python CryptoAPI initialization (`secrets`/`random`)
        minimal_env: dict[str, str] = {}
        if sys.platform == "win32":
            for key in ("SYSTEMROOT", "WINDIR"):
                val = os.environ.get(key)
                if val:
                    minimal_env[key] = val
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c", worker_script],
                input=stdin_json,
                text=True,
                capture_output=True,
                timeout=self.settings.timeout_sec,
                env=minimal_env,
            )
            return RawSandboxResult(
                timed_out=False,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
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
        cmd = [
            self.engine_binary,
            "run",
            "--rm",
            "-i",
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
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_json,
                text=True,
                capture_output=True,
                timeout=self.settings.timeout_sec + 4.0,
            )
            return RawSandboxResult(
                timed_out=False,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                driver_name=self.name,
            )
        except subprocess.TimeoutExpired:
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
                [resolved, "info"],
                capture_output=True,
                timeout=2.5,
                text=True,
            )
            if probe.returncode == 0:
                return binary
        except Exception:
            continue
    return None


def create_sandbox_driver(settings: SandboxSettings) -> SandboxDriver:
    mode = settings.driver.lower()
    if mode == "container":
        engine = _probe_container_engine()
        if not engine:
            raise RuntimeError(
                "Sandbox policy requested container isolation, but neither podman nor docker daemon is reachable."
            )
        return RootlessContainerDriver(engine, settings)

    if mode == "auto":
        engine = _probe_container_engine()
        if engine:
            return RootlessContainerDriver(engine, settings)
        if settings.require_container:
            raise RuntimeError(
                "require_container=true is set in policy, and no container runtime was detected."
            )
        return SubprocessSandboxDriver(settings)

    if settings.require_container:
        raise RuntimeError("Cannot use subprocess sandbox driver when require_container=true.")
    return SubprocessSandboxDriver(settings)
