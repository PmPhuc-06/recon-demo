"""Google dork query builder with operator validation and deprecation metadata."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from recon_demo.core.scope_guard import ScopeGuard

MAX_QUERY_LENGTH = 200

ACTIVE_OPERATORS: frozenset[str] = frozenset(
    {
        "site",
        "inurl",
        "allinurl",
        "intitle",
        "allintitle",
        "intext",
        "filetype",
        "ext",
        "location",
    }
)

DEPRECATED_OPERATOR_NOTES: dict[str, str] = {
    "cache": "Google deprecated the cache: operator and removed cached page links.",
    "related": "Google retired the related: operator for finding similar domains.",
    "info": "Google deprecated the info: operator for page metadata summaries.",
    "link": "Google deprecated the link: operator for backlink enumeration.",
}

SUPPORTED_OPERATORS: frozenset[str] = ACTIVE_OPERATORS | frozenset(DEPRECATED_OPERATOR_NOTES)


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _validate_and_format_parts(
    parts: Sequence[tuple[str, str]],
    config_path: str | Path | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    if not parts:
        raise ValueError("Dork query parts must not be empty.")

    guard: ScopeGuard | None = None
    tokens: list[str] = []
    operator_details: list[dict[str, Any]] = []

    for item in parts:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError("Each dork part must be a (operator, value) tuple.")
        raw_op, raw_val = item
        if not isinstance(raw_op, str) or not isinstance(raw_val, str):
            raise ValueError("Dork operator and value must be strings.")

        if _has_control_chars(raw_op) or _has_control_chars(raw_val):
            raise ValueError("Dork query must not contain control characters.")

        op = raw_op.strip().lower()
        val = raw_val.strip()
        if not op or op not in SUPPORTED_OPERATORS:
            raise ValueError(
                f"Unsupported dork operator {raw_op!r}; "
                f"supported: {sorted(SUPPORTED_OPERATORS)}."
            )
        if not val:
            raise ValueError(f"Value for dork operator {op!r} must not be empty.")

        if op == "site":
            if guard is None:
                guard = ScopeGuard(config_path)
            val = guard.require_passive(val)

        if any(ch.isspace() for ch in val):
            escaped_val = val.replace('"', "")
            if not escaped_val:
                raise ValueError(f"Value for dork operator {op!r} must not be empty.")
            token = f'{op}:"{escaped_val}"'
        else:
            token = f"{op}:{val}"
        tokens.append(token)

        if op in DEPRECATED_OPERATOR_NOTES:
            operator_details.append(
                {
                    "operator": op,
                    "value": val,
                    "status": "deprecated",
                    "note": DEPRECATED_OPERATOR_NOTES[op],
                }
            )
        else:
            operator_details.append(
                {
                    "operator": op,
                    "value": val,
                    "status": "active",
                    "note": None,
                }
            )

    query = " ".join(tokens)
    if not query or len(query) > MAX_QUERY_LENGTH or _has_control_chars(query):
        raise ValueError(
            f"Built dork query must be 1-{MAX_QUERY_LENGTH} characters without control chars."
        )

    return query, operator_details


def build_dork(
    parts: Sequence[tuple[str, str]],
    config_path: str | Path | None = None,
) -> str:
    """Validate dork parts and return the formatted Google dork query string."""
    query, _ = _validate_and_format_parts(parts, config_path=config_path)
    return query


def describe_dork(
    parts: Sequence[tuple[str, str]],
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Validate dork parts and return the query string with operator deprecation metadata."""
    query, operator_details = _validate_and_format_parts(parts, config_path=config_path)
    deprecated = [entry["operator"] for entry in operator_details if entry["status"] == "deprecated"]
    return {
        "module": "dork",
        "passive": True,
        "available": True,
        "source": "dork_builder",
        "query": query,
        "status": "deprecated" if deprecated else "active",
        "operators": operator_details,
        "error": None,
    }


def generate_dorks(
    domain: str,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a curated set of passive dork queries for a scoped domain."""
    target = ScopeGuard(config_path).require_passive(domain)
    templates: list[list[tuple[str, str]]] = [
        [("site", target), ("filetype", "pdf")],
        [("site", target), ("intitle", "index of")],
        [("site", target), ("inurl", "login")],
        [("site", target), ("ext", "xml")],
        [("cache", target)],
    ]
    queries = [describe_dork(parts, config_path=config_path) for parts in templates]
    return {
        "module": "dork",
        "target": target,
        "passive": True,
        "available": True,
        "source": "dork_builder",
        "queries": queries,
        "error": None,
    }
