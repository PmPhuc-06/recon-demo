"""Tests for CLI exit codes and flag-injection / subprocess safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from recon_demo import cli


def test_cli_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.main(["doctor"]) == 0

    out_json = tmp_path / "pipe.json"
    assert cli.main(["pipeline", "--domain", "example.com", "--offline", "--out", str(out_json)]) == 0
    assert out_json.is_file()

    out_html = tmp_path / "pipe.html"
    assert cli.main(["report", "--input", str(out_json), "--format", "html", "--out", str(out_html)]) == 0
    assert out_html.is_file()

    assert cli.main(["pipeline", "--domain", "notinscope.org", "--offline"]) == 2

    monkeypatch.setenv("RECON_AUTH_TOKEN", "lab-token")
    assert cli.main(["active", "portscan", "--target", "127.0.0.1", "--ports", "22,80"]) == 2
    assert cli.main(["active", "portscan", "--target", "example.com", "--ports", "22", "--authorized"]) == 2
    assert cli.main(["active", "portscan", "--target", "127.0.0.1", "--ports", "1-100", "--authorized"]) == 1


def test_cli_rejects_flag_injection_without_calling_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    def forbid_subprocess(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("subprocess.run must never be invoked for invalid CLI inputs")

    monkeypatch.setattr("recon_demo.core.safe_exec.subprocess.run", forbid_subprocess)

    rc_record = cli.main(["passive", "dns", "--domain", "example.com", "--record=-h"])
    rc_target = cli.main(["passive", "dns", "--target=-v.example.com"])

    assert rc_record == 1
    assert rc_target == 1
