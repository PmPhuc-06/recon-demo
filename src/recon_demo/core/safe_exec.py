"""Safe external CLI execution wrapper without shell invocation."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from typing import Any

MAX_STDOUT_CHARS = 4000
MAX_STDERR_CHARS = 1000


def run_tool(
    binary_name: str,
    args: Sequence[str],
    timeout: int = 15,
    supports_double_dash: bool = True,
    max_stdout: int = MAX_STDOUT_CHARS,
) -> dict[str, Any]:
    """Execute an external binary safely using an argument list and bounded output."""
    if not isinstance(binary_name, str) or not binary_name.strip():
        raise ValueError("binary_name must be a non-empty string.")

    resolved = shutil.which(binary_name)
    if resolved is None:
        return {
            "available": False,
            "tool": binary_name,
            "error": "not installed",
        }

    sanitized_args: list[str] = []
    for arg in args:
        arg_str = str(arg)
        if "\x00" in arg_str:
            raise ValueError("Command arguments must not contain null bytes.")
        sanitized_args.append(arg_str)

    cmd: list[str] = [resolved]
    if supports_double_dash:
        cmd.append("--")
    cmd.extend(sanitized_args)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        stdout_text = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr_text = exc.stderr if isinstance(exc.stderr, str) else ""
        return {
            "available": True,
            "tool": binary_name,
            "returncode": -1,
            "stdout": stdout_text[:max_stdout],
            "stderr": stderr_text[:MAX_STDERR_CHARS],
            "timed_out": True,
            "error": f"timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "available": True,
            "tool": binary_name,
            "returncode": -1,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "error": str(exc),
        }

    return {
        "available": True,
        "tool": binary_name,
        "returncode": proc.returncode,
        "stdout": proc.stdout[:max_stdout],
        "stderr": proc.stderr[:MAX_STDERR_CHARS],
        "timed_out": False,
        "error": None,
    }
