"""Tests for CLI exit codes and flag-injection / subprocess safety."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from recon_demo import cli, orchestrator
from recon_demo.passive import ip_geolocation


def test_cli_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.main(["doctor"]) == 0

    out_json = tmp_path / "pipe.json"
    assert cli.main(["pipeline", "--domain", "example.com", "--offline", "--out", str(out_json)]) == 0
    assert out_json.is_file()

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["summary"]["findings_with_errors"] == 0
    assert payload["summary"]["error_sources"] == []
    ipv6_geo = [
        item
        for item in payload["findings"]
        if item["module"] == "ip_geolocation" and item["target"] == "2001:db8::10"
    ]
    assert ipv6_geo and ipv6_geo[0]["error"] is None
    assert ipv6_geo[0]["data"]["available"] is True

    out_rdns = tmp_path / "rdns.json"
    assert cli.main(["passive", "rdns", "--ip", "192.0.2.10", "--offline", "--out", str(out_rdns)]) == 0
    rdns_payload = json.loads(out_rdns.read_text(encoding="utf-8"))
    assert rdns_payload["hostname"] == "web.example.com"
    assert rdns_payload["ptr_found"] is True

    assert cli.main(["passive", "rdns", "--ip", "8.8.8.8"]) == 2
    assert cli.main(["passive", "geoip", "--ip", "8.8.8.8"]) == 2

    out_html = tmp_path / "pipe.html"
    assert cli.main(["report", "--input", str(out_json), "--format", "html", "--out", str(out_html)]) == 0
    assert out_html.is_file()

    assert cli.main(["pipeline", "--domain", "notinscope.org", "--offline"]) == 2

    monkeypatch.setenv("RECON_AUTH_TOKEN", "lab-token")
    assert cli.main(["active", "portscan", "--target", "127.0.0.1", "--ports", "22,80"]) == 2
    assert cli.main(["active", "portscan", "--target", "example.com", "--ports", "22", "--authorized"]) == 2
    assert cli.main(["active", "portscan", "--target", "127.0.0.1", "--ports", "1-100", "--authorized"]) == 1


def test_cli_report_accepts_single_module_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    module_json = tmp_path / "whois.json"
    assert (
        cli.main(
            [
                "passive",
                "whois",
                "--domain",
                "example.com",
                "--offline",
                "--out",
                str(module_json),
            ]
        )
        == 0
    )

    md_out = tmp_path / "whois.md"
    assert cli.main(["report", "--input", str(module_json), "--format", "md", "--out", str(md_out)]) == 0
    assert "whois_lookup" in md_out.read_text(encoding="utf-8")

    html_out = tmp_path / "whois.html"
    assert cli.main(["report", "--input", str(module_json), "--format", "html", "--out", str(html_out)]) == 0
    assert "whois_lookup" in html_out.read_text(encoding="utf-8")


def test_cli_report_invalid_json_and_schema_exit_1_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    invalid_json = tmp_path / "invalid.json"
    invalid_json.write_text("{not-json", encoding="utf-8")
    assert cli.main(["report", "--input", str(invalid_json), "--format", "md"]) == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert captured.err.startswith("Error:")

    unknown_schema = tmp_path / "schema.json"
    unknown_schema.write_text(json.dumps({"foo": "bar"}), encoding="utf-8")
    assert cli.main(["report", "--input", str(unknown_schema), "--format", "md"]) == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert captured.err.startswith("Error:")

    incomplete_report = tmp_path / "incomplete.json"
    incomplete_report.write_text(
        json.dumps({"target": "example.com", "findings": []}),
        encoding="utf-8",
    )
    assert cli.main(["report", "--input", str(incomplete_report), "--format", "md"]) == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert captured.err.startswith("Error:")


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--source", "badsource"],
        ["--limit", "0"],
        ["--limit", "201"],
    ],
)
def test_cli_pipeline_rejects_invalid_harvester_options_early(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra_args: list[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    rc = cli.main(["pipeline", "--domain", "example.com", "--offline", *extra_args])
    assert rc == 1
    assert not (tmp_path / "reports" / "evidence").exists()


def test_run_pipeline_validates_harvester_options(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        orchestrator.run_pipeline("example.com", {"offline": True, "source": "badsource"})
    with pytest.raises(ValueError):
        orchestrator.run_pipeline("example.com", {"offline": True, "limit": 0})


def test_geoip_sample_contains_ipv6_documentation_address() -> None:
    res = ip_geolocation.lookup("2001:db8::10")
    assert res["available"] is True
    assert res["error"] is None
    assert res["data"]["ip"] == "2001:db8::10"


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
