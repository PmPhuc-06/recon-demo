"""Tests for Google dork builder validation and deprecation metadata."""

from __future__ import annotations

import pytest

from recon_demo.passive import dork


def test_build_dork_standard_query() -> None:
    assert dork.build_dork([("site", "example.com"), ("filetype", "pdf")]) == "site:example.com filetype:pdf"
    assert dork.build_dork([("site", "example.com"), ("intitle", "index of")]) == 'site:example.com intitle:"index of"'


def test_deprecated_operators_include_status_and_note() -> None:
    for op in ("cache", "related", "info", "link"):
        info = dork.describe_dork([(op, "example.com")])
        assert info["status"] == "deprecated"
        assert info["operators"][0]["status"] == "deprecated"
        assert info["operators"][0]["note"]


@pytest.mark.parametrize(
    "bad_parts",
    [
        [],
        [("unknownop", "example.com")],
        [("intext", "")],
        [("intext", "bad\nline")],
        [("intext", "x" * 200)],
    ],
)
def test_build_dork_rejects_invalid_queries(bad_parts: list[tuple[str, str]]) -> None:
    with pytest.raises(ValueError):
        dork.build_dork(bad_parts)


def test_build_dork_rejects_out_of_scope_site() -> None:
    with pytest.raises(PermissionError):
        dork.build_dork([("site", "evilexample.com")])
