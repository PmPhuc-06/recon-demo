"""Tests for flushed file logging into reports/recon.log."""

from __future__ import annotations

from pathlib import Path

import pytest

from recon_demo import cli
from recon_demo.core.logger import get_logger


def test_logger_writes_and_flushes_to_custom_path(tmp_path: Path) -> None:
    log_path = tmp_path / "recon.log"
    logger = get_logger("recon_demo.test_custom", log_file=log_path)
    logger.info("module=whois_lookup target=example.com status=ok")

    assert log_path.is_file()
    content = log_path.read_text(encoding="utf-8")
    assert "module=whois_lookup target=example.com status=ok" in content


def test_cli_pipeline_writes_non_empty_recon_log(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    out_json = tmp_path / "out.json"

    rc = cli.main(["pipeline", "--domain", "example.com", "--offline", "--out", str(out_json)])
    assert rc == 0

    log_file = tmp_path / "reports" / "recon.log"
    assert log_file.is_file()
    text = log_file.read_text(encoding="utf-8")
    assert len(text) > 0
    assert "module=dns_lookup target=example.com" in text
    assert "module=pipeline target=example.com status=ok" in text
