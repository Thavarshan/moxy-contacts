"""Controlled in-memory identity provider used by tests.

No production accounts, credentials, contacts, or personal information are used.
The provider signs real Ed25519 JWTs so application verification runs end to end.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contacts.auth_client import HttpResponse, TransportError

ISSUER = "https://auth.thavarshan.com"
AUDIENCE = "auth.thavarshan.com"
JWKS_URL = "https://auth.test/.well-known/jwks.json"


def _b64url(value: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


_PRIVATE_KEY = Ed25519PrivateKey.generate()
_PUBLIC_RAW = _PRIVATE_KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
KID = _b64url(secrets.token_bytes(16))
JWKS = {
    "keys": [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64url(_PUBLIC_RAW),
            "kid": KID,
            "use": "sig",
            "alg": "EdDSA",
        }
    ]
}


def sign_token(
    subject: str,
    *,
    issuer: str = ISSUER,
    audience: str = AUDIENCE,
    expires_in: int = 900,
    issued_at: int | None = None,
    kid: str = KID,
    private_key: Ed25519PrivateKey | None = None,
    extra: Mapping[str, object] | None = None,
) -> str:
    now = int(time.time()) if issued_at is None else issued_at
    claims: dict[str, Any] = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "exp": now + expires_in,
        "jti": str(uuid.uuid4()),
    }
    if extra:
        claims.update(extra)
    return jwt.encode(
        claims,
        private_key or _PRIVATE_KEY,
        algorithm="EdDSA",
        headers={"kid": kid},
    )


@dataclass
class _User:
    id: str
    first_name: str
    last_name: str
    email: str
    phone: str
    password: str
    date_of_birth: str | None = None
    is_active: bool = True
    email_verified_at: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def public(self) -> dict[str, object]:
        return {
            "id": self.id,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "email": self.email,
            "phone": self.phone,
            "date_of_birth": self.date_of_birth,
            "is_active": self.is_active,
            "is_admin": False,
            "email_verified_at": self.email_verified_at,
            "phone_verified_at": None,
            "last_login_at": None,
            "created_at": self.created_at,
            "updated_at": self.created_at,
        }


class FakeAuthTransport:
    """Deterministic HTTP boundary that follows the provider's documented API."""

    def __init__(self) -> None:
        self.users: dict[str, _User] = {}
        self.by_email: dict[str, _User] = {}
        self.verification_tokens: dict[str, str] = {}
        self.refresh_tokens: dict[str, dict[str, object]] = {}
        self.requests: list[tuple[str, str]] = []
        self.jwks_document: dict[str, object] = dict(JWKS)
        self.fail_next: str | None = None
        self.refresh_started = 0
        self.refresh_finished = 0

    def add_user(
        self,
        email: str,
        password: str = "Str0ng-Passw0rd!2026",
        *,
        verified: bool = True,
        active: bool = True,
        first_name: str = "Synthetic",
        last_name: str = "Person",
    ) -> str:
        user = _User(
            id=str(uuid.uuid4()),
            first_name=first_name,
            last_name=last_name,
            email=email.casefold(),
            phone="+14155552671",
            password=password,
            is_active=active,
            email_verified_at=datetime.now(UTC).isoformat() if verified else None,
        )
        self.users[user.id] = user
        self.by_email[user.email] = user
        return user.id

    def latest_verification_token(self, email: str) -> str:
        user = self.by_email[email.casefold()]
        for token, owner in reversed(list(self.verification_tokens.items())):
            if owner == user.id:
                return token
        raise AssertionError("No verification token was issued")

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        del timeout
        self.requests.append((method, url))
        path = urlsplit(url).path or "/"
        if self.fail_next:
            code = self.fail_next
            self.fail_next = None
            return HttpResponse(503 if code == "unavailable" else 500, {}, b"")
        if path == "/.well-known/jwks.json":
            return _json_response(200, self.jwks_document)
        payload: dict[str, Any] = {}
        if body:
            payload = json.loads(body.decode("utf-8"))
        bearer = headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if path == "/v1/register":
            return self._register(payload)
        if path == "/v1/verify-email":
            return self._verify(payload)
        if path == "/v1/login":
            return self._login(payload)
        if path == "/v1/refresh":
            return self._refresh(payload)
        if path == "/v1/logout":
            refresh = str(payload.get("refresh_token", ""))
            self.refresh_tokens.pop(refresh, None)
            return HttpResponse(204, {}, b"")
        if path == "/v1/logout-all":
            user_id = self._subject(bearer)
            if user_id is None:
                return _error(401, "invalid_token")
            for token in [
                token
                for token, session in self.refresh_tokens.items()
                if session["user_id"] == user_id
            ]:
                self.refresh_tokens.pop(token, None)
            return HttpResponse(204, {}, b"")
        if path == "/v1/me":
            user_id = self._subject(bearer)
            user = self.users.get(user_id or "")
            if user is None:
                return _error(401, "invalid_token")
            if not user.is_active:
                return _error(403, "account_inactive")
            return _json_response(200, user.public())
        return _error(404, "not_found")

    def _register(self, payload: Mapping[str, Any]) -> HttpResponse:
        required = ("first_name", "last_name", "email", "phone", "password")
        if any(not str(payload.get(name, "")).strip() for name in required):
            return _error(422, "validation_error")
        if len(str(payload["password"])) < 12:
            return _error(422, "validation_error")
        email = str(payload["email"]).strip().casefold()
        if email in self.by_email:
            return _error(409, "email_in_use")
        user = _User(
            id=str(uuid.uuid4()),
            first_name=str(payload["first_name"]).strip(),
            last_name=str(payload["last_name"]).strip(),
            email=email,
            phone=str(payload["phone"]).strip(),
            password=str(payload["password"]),
            date_of_birth=(str(payload["date_of_birth"]) if payload.get("date_of_birth") else None),
        )
        self.users[user.id] = user
        self.by_email[email] = user
        token = secrets.token_urlsafe(32)
        self.verification_tokens[token] = user.id
        return _json_response(201, {"user": user.public(), "email_verification_sent": True})

    def _verify(self, payload: Mapping[str, Any]) -> HttpResponse:
        token = str(payload.get("token", ""))
        user_id = self.verification_tokens.pop(token, None)
        user = self.users.get(user_id or "")
        if user is None:
            return _error(400, "invalid_verification_token")
        user.email_verified_at = datetime.now(UTC).isoformat()
        return _json_response(200, {"message": "Email verified"})

    def _login(self, payload: Mapping[str, Any]) -> HttpResponse:
        email = str(payload.get("email", "")).casefold()
        user = self.by_email.get(email)
        if user is None or not secrets.compare_digest(
            user.password, str(payload.get("password", ""))
        ):
            return _error(401, "invalid_credentials")
        if not user.is_active:
            return _error(403, "account_inactive")
        if user.email_verified_at is None:
            return _error(403, "email_not_verified")
        refresh = secrets.token_urlsafe(32)
        self.refresh_tokens[refresh] = {
            "user_id": user.id,
            "used": False,
            "family": str(uuid.uuid4()),
        }
        return _json_response(200, self._tokens(user.id, refresh))

    def _refresh(self, payload: Mapping[str, Any]) -> HttpResponse:
        token = str(payload.get("refresh_token", ""))
        self.refresh_started += 1
        session = self.refresh_tokens.get(token)
        if session is None or session["used"]:
            self.refresh_finished += 1
            return _error(401, "invalid_refresh_token")
        user = self.users.get(str(session["user_id"]))
        if user is None or not user.is_active:
            self.refresh_finished += 1
            return _error(401, "invalid_refresh_token")
        session["used"] = True
        replacement = secrets.token_urlsafe(32)
        self.refresh_tokens[replacement] = {
            "user_id": user.id,
            "used": False,
            "family": session["family"],
        }
        self.refresh_finished += 1
        return _json_response(200, self._tokens(user.id, replacement))

    def _tokens(self, user_id: str, refresh: str) -> dict[str, object]:
        return {
            "access_token": sign_token(user_id),
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": 900,
        }

    def _subject(self, token: str) -> str | None:
        try:
            payload = jwt.decode(
                token,
                _PUBLIC_KEY,
                algorithms=["EdDSA"],
                issuer=ISSUER,
                audience=AUDIENCE,
            )
        except jwt.PyJWTError:
            return None
        return str(payload.get("sub", ""))


_PUBLIC_KEY = _PRIVATE_KEY.public_key()


def _json_response(status: int, payload: Mapping[str, object]) -> HttpResponse:
    return HttpResponse(status, {"content-type": "application/json"}, json.dumps(payload).encode())


def _error(status: int, code: str) -> HttpResponse:
    return _json_response(status, {"error": {"code": code, "message": code}})


class UnavailableTransport(FakeAuthTransport):
    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        raise TransportError("offline")


class _ProviderRequestHandler(BaseHTTPRequestHandler):
    provider: FakeAuthTransport

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else None
        headers = {key: value for key, value in self.headers.items()}
        response = self.provider.send(
            method,
            f"http://127.0.0.1:{self.server.server_port}{self.path}",
            headers,
            body,
            5.0,
        )
        self.send_response(response.status)
        for key, value in response.headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(response.body)))
        self.end_headers()
        if response.body:
            self.wfile.write(response.body)

    def log_message(self, format: str, *args: object) -> None:
        del format, args


@contextmanager
def fake_provider_server(provider: FakeAuthTransport) -> Iterator[str]:
    handler = type("ProviderHandler", (_ProviderRequestHandler,), {"provider": provider})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
