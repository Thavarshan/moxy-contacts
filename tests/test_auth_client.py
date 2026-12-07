"""Identity-provider client contract tests with synthetic HTTP responses."""

from __future__ import annotations

import json
from collections.abc import Mapping

import pytest

from contacts.auth_client import (
    AuthClient,
    AuthProtocolError,
    AuthResponseError,
    AuthUnavailableError,
    HttpResponse,
)


class StubTransport:
    def __init__(self, response: HttpResponse) -> None:
        self.response = response

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        del method, url, headers, body, timeout
        return self.response


def _client(response: HttpResponse) -> AuthClient:
    return AuthClient(
        "https://auth.test", "https://auth.test/jwks", transport=StubTransport(response)
    )


def test_server_error_with_empty_body_is_unavailable_not_malformed() -> None:
    with pytest.raises(AuthUnavailableError):
        _client(HttpResponse(503, {}, b"")).login("a@example.test", "password")


def test_structured_validation_error_preserves_safe_fields() -> None:
    payload = {
        "error": {
            "code": "validation_error",
            "message": "Request validation failed",
            "fields": [{"field": "email", "message": "Enter a valid email address."}],
        }
    }
    with pytest.raises(AuthResponseError) as raised:
        _client(HttpResponse(422, {}, json.dumps(payload).encode())).register(
            first_name="Synthetic",
            last_name="Person",
            email="bad",
            phone="+14155552671",
            password="Str0ng-Passw0rd!2026",
            date_of_birth=None,
        )
    assert raised.value.status == 422
    assert raised.value.code == "validation_error"
    assert raised.value.fields == ({"field": "email", "message": "Enter a valid email address."},)
    assert "password" not in raised.value.provider_message.casefold()


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(302, {"location": "https://elsewhere.example"}, b""),
        HttpResponse(200, {}, b"not-json"),
        HttpResponse(200, {}, json.dumps({"access_token": "x"}).encode()),
        HttpResponse(200, {}, b"{}"),
    ],
)
def test_malformed_or_redirected_responses_fail_closed(response: HttpResponse) -> None:
    with pytest.raises(AuthProtocolError):
        _client(response).login("a@example.test", "password")


def test_token_pair_and_user_profile_are_parsed() -> None:
    tokens = {
        "access_token": "access",
        "refresh_token": "refresh",
        "token_type": "Bearer",
        "expires_in": 900,
    }
    pair = _client(HttpResponse(200, {}, json.dumps(tokens).encode())).login(
        "a@example.test", "password"
    )
    assert pair.access_token == "access"
    assert pair.expires_in == 900

    user = {
        "id": "118d40af-a1e9-4d03-b4b1-35f77e6dac10",
        "first_name": "Synthetic",
        "last_name": "Person",
        "email": "a@example.test",
        "phone": "+14155552671",
        "date_of_birth": None,
        "is_active": True,
        "is_admin": False,
        "email_verified_at": "2026-01-01T00:00:00Z",
        "phone_verified_at": None,
        "last_login_at": None,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }
    profile = _client(HttpResponse(200, {}, json.dumps(user).encode())).me("access")
    assert profile.id == user["id"]
    assert profile.display_name == "Synthetic Person"
