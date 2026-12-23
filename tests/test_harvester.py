"""Tests for theHarvester wrapper whitelist, offline mode, and JSON parsing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from recon_demo.passive import harvester


def test_harvester_offline_sample() -> None:
    res = harvester.harvest("example.com", source="crtsh", limit=50, offline=True)
    assert res["available"] is True
    assert res["source"] == "offline sample"
    assert res["data"]["emails"]
    assert res["data"]["hosts"]
    assert res["data"]["ips"]
    assert res["data"]["urls"]


def test_harvester_rejects_unlisted_source_and_excess_limit() -> None:
    with pytest.raises(ValueError):
        harvester.harvest("example.com", source="shodan", offline=True)
    with pytest.raises(ValueError):
        harvester.harvest("example.com", source="crtsh", limit=201, offline=True)


def test_validate_source_and_limit_helpers() -> None:
    assert harvester.validate_source(" CRTSh ") == "crtsh"
    assert harvester.validate_limit(10) == 10

    with pytest.raises(ValueError):
        harvester.validate_source("shodan")
    with pytest.raises(ValueError):
        harvester.validate_source("  ")

    for bad_limit in (0, -1, 201, True, "10"):
        with pytest.raises(ValueError):
            harvester.validate_limit(bad_limit)  # type: ignore[arg-type]


def test_harvester_missing_binary_returns_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("recon_demo.passive.harvester.shutil.which", lambda _name: None)
    res = harvester.harvest("example.com", source="crtsh", offline=False)
    assert res["available"] is False
    assert "hint" in res and res["hint"]


def test_harvester_parses_json_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "recon_demo.passive.harvester.shutil.which",
        lambda name: "/usr/bin/theHarvester" if name == "theHarvester" else None,
    )

    def fake_run_tool(_binary: str, args: list[str], **_kwargs: object) -> dict[str, object]:
        out_base = Path(args[args.index("-f") + 1])
        out_base.with_suffix(".json").write_text(
            json.dumps(
                {
                    "emails": ["sec@example.com"],
                    "hosts": ["app.example.com"],
                    "ips": ["192.0.2.99"],
                    "urls": ["https://app.example.com"],
                }
            ),
            encoding="utf-8",
        )
        return {"available": True, "tool": "theHarvester", "returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr("recon_demo.passive.harvester.run_tool", fake_run_tool)
    res = harvester.harvest("example.com", source="crtsh", offline=False)
    assert res["available"] is True
    assert res["data"]["emails"] == ["sec@example.com"]
    assert res["data"]["hosts"] == ["app.example.com"]
