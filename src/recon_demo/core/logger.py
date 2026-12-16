"""Logging setup writing to stderr and reports/recon.log."""

from __future__ import annotations

import logging
import sys
from pathlib import Path


class _FlushingFileHandler(logging.FileHandler):
    """FileHandler that flushes after every emitted log record."""

    def emit(self, record: logging.LogRecord) -> None:
        super().emit(record)
        self.flush()


def get_logger(
    name: str = "recon_demo",
    log_file: str | Path = "reports/recon.log",
    level: int = logging.INFO,
    stderr_level: int = logging.WARNING,
) -> logging.Logger:
    """Configure and return a logger that writes to stderr and a flushed log file."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    log_path = Path(log_file).resolve()
    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    existing_file: _FlushingFileHandler | None = None
    has_stderr = False
    for handler in list(logger.handlers):
        if isinstance(handler, _FlushingFileHandler):
            if Path(handler.baseFilename).resolve() == log_path:
                existing_file = handler
            else:
                logger.removeHandler(handler)
                handler.close()
        elif isinstance(handler, logging.StreamHandler):
            has_stderr = True

    if not has_stderr:
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setLevel(stderr_level)
        stderr_handler.setFormatter(formatter)
        logger.addHandler(stderr_handler)

    if existing_file is None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = _FlushingFileHandler(log_path, encoding="utf-8")
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger
