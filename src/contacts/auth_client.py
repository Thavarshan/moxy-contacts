"""Typed HTTP client for the central auth.thavarshan.com identity provider.

External authentication transport is kept separate from Flask routes, contact
business logic, and D1 operations. The client validates response envelopes,
maps provider errors to safe exceptions, and never logs token or password
material.
"""

from __future__ import annotations

import json
import ssl
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

MAX_RESPONSE_BYTES = 256 * 1024


class TransportError(RuntimeError):
    """A network or TLS failure while contacting the identity provider."""


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


class HttpTransport(Protocol):
    """Minimal synchronous HTTP transport used by the authentication client."""

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse: ...


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, hdrs: Any, newurl: str
    ) -> None:
        return None


class UrllibTransport:
    """TLS-verifying transport for local development, tests, and scripts."""

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        context = ssl.create_default_context()
        opener = build_opener(HTTPSHandler(context=context), _NoRedirectHandler())
        request = Request(url, data=body, headers=dict(headers), method=method)
        try:
            with opener.open(request, timeout=timeout) as response:
                payload = response.read(MAX_RESPONSE_BYTES + 1)
                return HttpResponse(
                    status=response.status,
                    headers={key.casefold(): value for key, value in response.headers.items()},
                    body=payload,
                )
        except HTTPError as error:
            return HttpResponse(
                status=error.code,
                headers={key.casefold(): value for key, value in error.headers.items()},
                body=error.read(MAX_RESPONSE_BYTES + 1),
            )
        except (URLError, TimeoutError, OSError, ValueError) as error:
            raise TransportError("The identity provider could not be reached.") from error


class WorkerFetchTransport:
    """Cloudflare Worker transport backed by the runtime ``fetch`` API."""

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        try:
            from js import AbortController, Headers, Object, clearTimeout, fetch, setTimeout
            from pyodide.ffi import run_sync
        except ImportError as error:  # pragma: no cover - only outside Workers
            raise TransportError("Worker fetch is only available in a Python Worker.") from error

        controller = AbortController.new()
        timer = setTimeout(lambda: controller.abort(), max(1, int(timeout * 1000)))
        options = Object.new()
        options.method = method
        options.redirect = "manual"
        options.signal = controller.signal
        request_headers = Headers.new()
        for name, value in headers.items():
            request_headers.set(name, value)
        options.headers = request_headers
        if body is not None:
            options.body = body.decode("utf-8")

        async def perform() -> tuple[int, str]:
            response = await fetch(url, options)
            text = await response.text()
            return int(response.status), str(text)

        try:
            status, text = run_sync(perform())
        except Exception as error:  # JS exceptions do not share a Python base class.
            raise TransportError("The identity provider could not be reached.") from error
        finally:
            clearTimeout(timer)
        payload = text.encode("utf-8")
        if len(payload) > MAX_RESPONSE_BYTES:
            raise TransportError("The identity provider returned an oversized response.")
        return HttpResponse(status=status, headers={}, body=payload)


def default_transport() -> HttpTransport:
    """Select the Worker runtime transport when available, otherwise urllib."""
    try:
        import js  # noqa: F401
    except ImportError:
        return UrllibTransport()
    return WorkerFetchTransport()


class AuthClientError(Exception):
    """Base class for safe authentication client failures."""

    message = "Authentication is temporarily unavailable."


class AuthUnavailableError(AuthClientError):
    """The provider could not be reached or returned a server failure."""

    message = "Authentication is temporarily unavailable. Try again in a moment."


class AuthProtocolError(AuthClientError):
    """The provider returned a response that violates the documented contract."""

    message = "Authentication is temporarily unavailable. Try again in a moment."


@dataclass(frozen=True, slots=True)
class AuthResponseError(AuthClientError):
    """A structured error response from the identity provider."""

    status: int
    code: str
    provider_message: str
    fields: tuple[Mapping[str, str], ...] = field(default_factory=tuple)

    @property
    def message(self) -> str:  # type: ignore[override]
        return "The authentication request could not be completed."


@dataclass(frozen=True, slots=True)
class ProviderUser:
    id: str
    first_name: str
    last_name: str
    email: str
    phone: str
    date_of_birth: str | None
    is_active: bool
    is_admin: bool
    email_verified_at: str | None
    phone_verified_at: str | None
    last_login_at: str | None
    created_at: str
    updated_at: str

    @property
    def display_name(self) -> str:
        return f"{self.first_name} {self.last_name}".strip()


@dataclass(frozen=True, slots=True)
class TokenPair:
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int


@dataclass(frozen=True, slots=True)
class RegistrationResult:
    user: ProviderUser
    email_verification_sent: bool


class AuthClient:
    """Synchronous, timeout-bounded client for the identity provider API."""

    def __init__(
        self,
        base_url: str,
        jwks_url: str,
        *,
        connect_timeout: float = 5.0,
        read_timeout: float = 10.0,
        transport: HttpTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.jwks_url = jwks_url
        self.connect_timeout = max(0.1, connect_timeout)
        self.read_timeout = max(0.1, read_timeout)
        self._transport = transport or default_transport()

    def register(
        self,
        *,
        first_name: str,
        last_name: str,
        email: str,
        phone: str,
        password: str,
        date_of_birth: str | None,
    ) -> RegistrationResult:
        payload: dict[str, object] = {
            "first_name": first_name,
            "last_name": last_name,
            "email": email,
            "phone": phone,
            "password": password,
        }
        if date_of_birth:
            payload["date_of_birth"] = date_of_birth
        body = self._request("POST", "/v1/register", json_body=payload)
        return RegistrationResult(
            user=_user_from_mapping(body.get("user")),
            email_verification_sent=bool(body.get("email_verification_sent")),
        )

    def verify_email(self, token: str) -> None:
        self._request("POST", "/v1/verify-email", json_body={"token": token})

    def login(self, email: str, password: str) -> TokenPair:
        body = self._request("POST", "/v1/login", json_body={"email": email, "password": password})
        return _token_pair_from_mapping(body)

    def refresh(self, refresh_token: str) -> TokenPair:
        body = self._request("POST", "/v1/refresh", json_body={"refresh_token": refresh_token})
        return _token_pair_from_mapping(body)

    def logout(self, refresh_token: str) -> None:
        self._request("POST", "/v1/logout", json_body={"refresh_token": refresh_token})

    def logout_all(self, access_token: str) -> None:
        self._request("POST", "/v1/logout-all", bearer=access_token)

    def me(self, access_token: str) -> ProviderUser:
        body = self._request("GET", "/v1/me", bearer=access_token)
        return _user_from_mapping(body)

    def fetch_jwks(self) -> Mapping[str, Any]:
        body = self._request("GET", self.jwks_url, absolute_url=True)
        return body

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Mapping[str, object] | None = None,
        bearer: str | None = None,
        absolute_url: bool = False,
    ) -> dict[str, Any]:
        url = path if absolute_url else f"{self.base_url}{path}"
        headers = {"Accept": "application/json", "User-Agent": "moxy-contacts/1.0"}
        body: bytes | None = None
        if json_body is not None:
            body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"

        try:
            response = self._transport.send(
                method,
                url,
                headers,
                body,
                max(self.connect_timeout, self.read_timeout),
            )
        except TransportError as error:
            raise AuthUnavailableError from error

        if len(response.body) > MAX_RESPONSE_BYTES:
            raise AuthProtocolError
        if 300 <= response.status < 400:
            raise AuthProtocolError
        if response.status == 204:
            return {}
        if response.status >= 500:
            raise AuthUnavailableError
        payload = _decode_json(response.body)
        if response.status >= 400:
            raise _error_from_payload(response.status, payload)
        if not isinstance(payload, Mapping):
            raise AuthProtocolError
        return dict(payload)


def _decode_json(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuthProtocolError from error


def _error_from_payload(status: int, payload: Any) -> AuthResponseError:
    if not isinstance(payload, Mapping):
        return AuthResponseError(status, "invalid_response", "Invalid response")
    error = payload.get("error")
    if not isinstance(error, Mapping):
        return AuthResponseError(status, "invalid_response", "Invalid response")
    fields: list[Mapping[str, str]] = []
    raw_fields = error.get("fields")
    if isinstance(raw_fields, list):
        for item in raw_fields[:20]:
            if isinstance(item, Mapping):
                fields.append(
                    {
                        "field": str(item.get("field", "")),
                        "message": str(item.get("message", "")),
                    }
                )
    return AuthResponseError(
        status=status,
        code=str(error.get("code", "unknown_error")),
        provider_message=str(error.get("message", "")),
        fields=tuple(fields),
    )


def _token_pair_from_mapping(body: Mapping[str, Any]) -> TokenPair:
    access_token = body.get("access_token")
    refresh_token = body.get("refresh_token")
    token_type = body.get("token_type")
    expires_in = body.get("expires_in")
    if (
        not isinstance(access_token, str)
        or not isinstance(refresh_token, str)
        or token_type != "Bearer"
        or not isinstance(expires_in, int)
    ):
        raise AuthProtocolError
    return TokenPair(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type=token_type,
        expires_in=expires_in,
    )


def _user_from_mapping(value: Any) -> ProviderUser:
    if not isinstance(value, Mapping):
        raise AuthProtocolError
    try:
        return ProviderUser(
            id=str(value["id"]),
            first_name=str(value["first_name"]),
            last_name=str(value["last_name"]),
            email=str(value["email"]),
            phone=str(value["phone"]),
            date_of_birth=(
                str(value["date_of_birth"]) if value.get("date_of_birth") is not None else None
            ),
            is_active=bool(value["is_active"]),
            is_admin=bool(value["is_admin"]),
            email_verified_at=(
                str(value["email_verified_at"])
                if value.get("email_verified_at") is not None
                else None
            ),
            phone_verified_at=(
                str(value["phone_verified_at"])
                if value.get("phone_verified_at") is not None
                else None
            ),
            last_login_at=(
                str(value["last_login_at"]) if value.get("last_login_at") is not None else None
            ),
            created_at=str(value["created_at"]),
            updated_at=str(value["updated_at"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise AuthProtocolError from error
