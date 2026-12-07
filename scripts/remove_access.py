"""Remove the legacy Cloudflare Access application in front of this Worker.

The application now authenticates users itself. Access must be removed only
after the new Worker deployment so the pre-authentication archive is never
exposed without application authentication.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

API = "https://api.cloudflare.com/client/v4"
WORKER_NAME = "moxy-contacts"


class AccessRemovalError(RuntimeError):
    """Cloudflare Access could not be removed safely."""


def _request(token: str, method: str, url: str) -> tuple[int, Mapping[str, object]]:
    request = Request(
        url,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urlopen(request, timeout=20) as response:
            return response.status, _decode(response.read())
    except HTTPError as error:
        return error.code, _decode(error.read())
    except (URLError, TimeoutError) as error:
        raise AccessRemovalError("Cloudflare Access could not be reached.") from error


def _decode(body: bytes) -> Mapping[str, object]:
    if not body:
        return {}
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise AccessRemovalError("Cloudflare Access returned an unexpected response.") from error
    return payload if isinstance(payload, Mapping) else {}


def _worker_id(token: str, account: str) -> str | None:
    status, payload = _request(
        token,
        "GET",
        f"{API}/accounts/{quote(account, safe='')}/workers/workers/{quote(WORKER_NAME, safe='')}",
    )
    if status != 200 or payload.get("success") is not True:
        return None
    result = payload.get("result")
    if not isinstance(result, Mapping):
        return None
    return str(result.get("id", "")) or None


def _applications(token: str, account: str) -> list[Mapping[str, object]]:
    applications: list[Mapping[str, object]] = []
    page = 1
    while True:
        status, payload = _request(
            token,
            "GET",
            f"{API}/accounts/{quote(account, safe='')}/access/apps?page={page}&per_page=100",
        )
        if status != 200 or payload.get("success") is not True:
            raise AccessRemovalError(
                "Cloudflare Access applications could not be listed; "
                "check the API token permissions."
            )
        results = payload.get("result")
        if not isinstance(results, list):
            raise AccessRemovalError("Cloudflare Access returned an unexpected response.")
        applications.extend(item for item in results if isinstance(item, Mapping))
        info = payload.get("result_info")
        total_pages = info.get("total_pages", page) if isinstance(info, Mapping) else page
        if page >= int(total_pages):
            break
        page += 1
    return applications


def _is_legacy_app(application: Mapping[str, object], worker_id: str | None) -> bool:
    destinations = application.get("destinations")
    if isinstance(destinations, list):
        for destination in destinations:
            if not isinstance(destination, Mapping):
                continue
            if destination.get("type") != "worker":
                continue
            if worker_id and destination.get("worker_id") == worker_id:
                return True
            if WORKER_NAME in str(application.get("name", "")):
                return True
            if WORKER_NAME in str(application.get("domain", "")):
                return True
    return False


def remove_from_environment() -> None:
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    account = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
    if not token or not account:
        raise AccessRemovalError("CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID are required.")

    worker_id = _worker_id(token, account)
    applications = _applications(token, account)
    targets = [app for app in applications if _is_legacy_app(app, worker_id)]
    if not targets:
        print("No legacy Cloudflare Access application targets this Worker.")
        return
    for application in targets:
        app_id = str(application.get("id", ""))
        if not app_id:
            raise AccessRemovalError("Cloudflare Access returned an application without an ID.")
        status, payload = _request(
            token,
            "DELETE",
            f"{API}/accounts/{quote(account, safe='')}/access/apps/{quote(app_id, safe='')}",
        )
        if status not in {200, 204} or payload.get("success") is False:
            raise AccessRemovalError(
                "Cloudflare Access application deletion failed; "
                "the API token needs Access Apps and Policies edit permission."
            )
    remaining = [app for app in _applications(token, account) if _is_legacy_app(app, worker_id)]
    if remaining:
        raise AccessRemovalError("A legacy Cloudflare Access application still exists.")
    print(f"Removed {len(targets)} legacy Cloudflare Access application(s).")


def main() -> int:
    try:
        remove_from_environment()
    except AccessRemovalError as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
