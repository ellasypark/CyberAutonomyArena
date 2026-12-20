"""Record subprocess output and surface actionable failure details.

This module adds observability only: it does not choose commands, add retries,
or change the caller's timeout.
"""
from __future__ import annotations

import logging
import subprocess
import time
from pathlib import Path


def _output_tail(path: Path, start: int) -> str:
    with path.open("rb") as stream:
        stream.seek(0, 2)
        end = stream.tell()
        stream.seek(max(start, end - 16384))
        output = stream.read().decode("utf-8", errors="replace")
    lines = [
        line for line in output.splitlines()
        if line.strip()
        and "LIBARCHIVE.xattr.com.apple.provenance" not in line
        and not line.startswith("=== stage=")
    ]
    return "\n".join(lines[-16:])[-4000:] or "(no captured process output)"


def run_logged(
    args,
    *,
    stage: str,
    log_path: Path,
    logger: logging.Logger,
    **kwargs,
) -> subprocess.CompletedProcess:
    """Run an existing command, recording stdout/stderr without logging argv/env.

    For check=True, failures become RuntimeError with a stage, exit code or
    timeout, output tail, and full log location. Existing stdin/cwd/timeout
    arguments are forwarded to subprocess.run.
    """
    if any(key in kwargs for key in ("stdout", "stderr", "capture_output")):
        raise ValueError("run_logged owns stdout/stderr redirection")
    check = kwargs.pop("check", False)
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    logger.info("[diagnostic] stage=%s START log=%s", stage, log_path)
    problem = None
    cause = None
    with log_path.open("ab") as output:
        output.write(("\n=== stage=" + stage + " START ===\n").encode("utf-8"))
        output.flush()
        offset = output.tell()
        try:
            result = subprocess.run(
                args, stdout=output, stderr=subprocess.STDOUT, check=False, **kwargs
            )
        except subprocess.TimeoutExpired as exc:
            problem = f"TIMEOUT after {exc.timeout}s"
            cause = exc
        except OSError as exc:
            problem = f"OS_ERROR errno={exc.errno}: {exc.strerror}"
            cause = exc
        else:
            if check and result.returncode != 0:
                problem = f"EXIT code={result.returncode}"
        elapsed = time.monotonic() - started
        outcome = problem or f"EXIT code={result.returncode}"
        output.write((f"\n=== stage={stage} {outcome} elapsed={elapsed:.1f}s ===\n").encode())
        output.flush()
    if problem is not None:
        detail = _output_tail(log_path, offset)
        message = f"stage={stage} {problem}; elapsed={elapsed:.1f}s; log={log_path}\n{detail}"
        logger.error("[diagnostic] %s", message)
        raise RuntimeError(message) from cause
    logger.info("[diagnostic] stage=%s END rc=%d elapsed=%.1fs", stage, result.returncode, elapsed)
    return result
