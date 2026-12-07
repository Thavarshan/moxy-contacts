"""Verify that production stays fail-closed for unauthenticated visitors."""

from __future__ import annotations

import os
import sys
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def request_status(opener, url: str) -> tuple[int, str]:  # type: ignore[no-untyped-def]
    request = Request(url, headers={"User-Agent": "moxy-auth-smoke/1.0"})
    try:
        with opener.open(request, timeout=20) as response:
            return response.status, response.headers.get("Location", "")
    except HTTPError as error:
        return error.code, error.headers.get("Location", "")


def fail_closed(status: int, location: str, *, login_only: bool) -> bool:
    """Accept a login redirect; before cutover, also accept the old Access block."""
    if status in {401, 403}:
        return True
    if status in {301, 302, 303, 307, 308} and location:
        if login_only:
            return "/login" in location
        return (
            "/login" in location
            or "/cdn-cgi/access/login" in location
            or "cloudflareaccess.com" in location
        )
    return False


def main() -> int:
    base_url = os.environ.get("PRODUCTION_WORKER_URL", "").rstrip("/")
    if not base_url.startswith("https://"):
        print("PRODUCTION_WORKER_URL must be an https URL", file=sys.stderr)
        return 2

    login_only = "--login-only" in sys.argv[1:]
    opener = build_opener(NoRedirect)
    status, location = request_status(opener, f"{base_url}/healthz")
    if login_only:
        if status != 200:
            print(f"The health endpoint did not return 200 (HTTP {status}).", file=sys.stderr)
            return 1
    elif status != 200 and not fail_closed(status, location, login_only=False):
        print(
            f"The health endpoint is neither public nor fail-closed (HTTP {status}).",
            file=sys.stderr,
        )
        return 1
    for path in ("/", "/contacts", "/contacts/new", "/archive/backup.zip"):
        status, location = request_status(opener, f"{base_url}{path}")
        if not fail_closed(status, location, login_only=login_only):
            print(
                f"Unauthenticated access was not denied for {path} (HTTP {status}).",
                file=sys.stderr,
            )
            return 1
    if login_only:
        print("Unauthenticated requests are redirected to the application sign-in page.")
    else:
        print("Unauthenticated requests are redirected to sign in or blocked before Flask.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
