"""Assign legacy unowned contacts to the configured owner before deployment."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run_d1(command: str) -> list[object]:
    result = subprocess.run(
        [
            "uv",
            "run",
            "pywrangler",
            "d1",
            "execute",
            "DB",
            "--remote",
            "--env",
            "production",
            "--json",
            "--command",
            command,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stdout + result.stderr)
    payload = _parse_json_list(result.stdout)
    if payload is None:
        detail = (result.stdout + result.stderr).strip()
        raise RuntimeError(f"Wrangler did not return JSON from D1: {detail[:1000]}")
    return payload


def _parse_json_list(text: str) -> list[object] | None:
    decoder = json.JSONDecoder()
    for index, character in enumerate(text):
        if character not in "[{":
            continue
        try:
            payload, _ = decoder.raw_decode(text, index)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, list):
            return payload
    return None


def main() -> int:
    raw_owner = os.environ.get("LEGACY_OWNER_USER_ID", "").strip()
    try:
        owner_id = str(uuid.UUID(raw_owner))
    except (ValueError, AttributeError):
        print("LEGACY_OWNER_USER_ID must be a valid user UUID.", file=sys.stderr)
        return 2

    try:
        _run_d1(f"UPDATE contacts SET owner_id='{owner_id}' WHERE owner_id IS NULL;")
        rows = _run_d1("SELECT COUNT(*) AS unowned FROM contacts WHERE owner_id IS NULL;")
    except RuntimeError as error:
        print(f"Legacy ownership migration failed: {error}", file=sys.stderr)
        return 1

    unowned = None
    for entry in rows:
        if isinstance(entry, dict):
            results = entry.get("results")
            if isinstance(results, list) and results and isinstance(results[0], dict):
                unowned = results[0].get("unowned")
    if unowned != 0:
        print(
            f"Legacy contacts remain unowned ({unowned!r}); refusing deployment.",
            file=sys.stderr,
        )
        return 1
    print(f"Legacy contacts are owned by {owner_id}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
