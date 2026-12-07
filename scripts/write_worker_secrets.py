"""Write or remove a temporary JSON file consumed by Wrangler during deployment."""

from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

REQUIRED = ("SESSION_SECRET", "SESSION_ENCRYPTION_KEY", "LEGACY_OWNER_USER_ID")


def _valid_owner(value: str) -> bool:
    try:
        return str(uuid.UUID(value)) == value.casefold()
    except (ValueError, AttributeError):
        return False


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--remove":
        if len(sys.argv) != 3:
            print("Usage: write_worker_secrets.py --remove PATH", file=sys.stderr)
            return 2
        Path(sys.argv[2]).unlink(missing_ok=True)
        return 0
    if len(sys.argv) != 2:
        print("Usage: write_worker_secrets.py PATH", file=sys.stderr)
        return 2

    secrets: dict[str, str] = {}
    for name in REQUIRED:
        value = os.environ.get(name, "").strip()
        if not value:
            print(f"{name} is required", file=sys.stderr)
            return 1
        if name == "LEGACY_OWNER_USER_ID" and not _valid_owner(value):
            print("LEGACY_OWNER_USER_ID must be a valid UUID", file=sys.stderr)
            return 1
        secrets[name] = value
    secret_file = Path(sys.argv[1])
    secret_file.write_text(json.dumps(secrets), encoding="utf-8")
    secret_file.chmod(0o600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
