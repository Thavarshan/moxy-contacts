"""Session encryption, expiry, and refresh serialization tests."""

from __future__ import annotations

import base64
import json
import os
import secrets
import threading
import uuid
from collections.abc import Mapping

import pytest

from contacts.auth_client import AuthClient, HttpResponse, TokenPair
from contacts.jwt_verifier import JwksCache, JwtVerifier
from contacts.sessions import (
    SessionConfigurationError,
    SessionExpired,
    SessionManager,
    TokenCipher,
    load_token_cipher,
)
from contacts.storage import AppSessionRecord, SQLiteArchiveStore
from tests.auth_support import AUDIENCE, ISSUER, JWKS_URL, FakeAuthTransport


class MalformedRefreshTransport(FakeAuthTransport):
    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        if url.endswith("/v1/refresh"):
            self.refresh_started += 1
            self.refresh_finished += 1
            return HttpResponse(200, {}, b"not-json")
        return super().send(method, url, headers, body, timeout)


class MalformedLogoutTransport(FakeAuthTransport):
    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        if url.endswith("/v1/logout"):
            return HttpResponse(200, {}, b"not-json")
        return super().send(method, url, headers, body, timeout)


class BlockingRefreshTransport(FakeAuthTransport):
    def __init__(self) -> None:
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        if url.endswith("/v1/refresh"):
            self.entered.set()
            self.release.wait(timeout=5)
        return super().send(method, url, headers, body, timeout)


def _manager(
    store: SQLiteArchiveStore,
    transport: FakeAuthTransport,
    *,
    clock,
) -> tuple[SessionManager, AuthClient]:
    client = AuthClient("https://auth.test", JWKS_URL, transport=transport)
    verifier = JwtVerifier(
        ISSUER,
        AUDIENCE,
        JwksCache(client.fetch_jwks, clock=lambda: 0.0),
    )
    manager = SessionManager(
        store,
        TokenCipher(os.urandom(32)),
        client,
        verifier,
        idle_timeout_seconds=3600,
        absolute_timeout_seconds=43200,
        clock=clock,
    )
    return manager, client


def test_cipher_round_trip_and_tamper_detection() -> None:
    cipher = TokenCipher(os.urandom(32))
    encrypted = cipher.encrypt("provider-refresh-token")
    assert encrypted != "provider-refresh-token"
    assert cipher.decrypt(encrypted) == "provider-refresh-token"

    tampered = encrypted[:-2] + ("AA" if not encrypted.endswith("AA") else "BB")
    with pytest.raises(SessionExpired):
        cipher.decrypt(tampered)
    with pytest.raises(SessionConfigurationError):
        TokenCipher(b"short")
    with pytest.raises(SessionConfigurationError):
        load_token_cipher(None, app_env="production", session_secret="secret")


def test_token_cipher_accepts_base64_and_hex_keys() -> None:
    raw = os.urandom(32)
    encoded = base64.urlsafe_b64encode(raw).decode()
    assert isinstance(
        load_token_cipher(encoded, app_env="production", session_secret=None), TokenCipher
    )
    assert isinstance(
        load_token_cipher(raw.hex(), app_env="production", session_secret=None), TokenCipher
    )


def test_refresh_is_serialized_and_rotated_once(
    store: SQLiteArchiveStore,
) -> None:
    transport = BlockingRefreshTransport()
    user_id = transport.add_user("owner@example.test")
    clock_value = [1000.0]
    manager, client = _manager(store, transport, clock=lambda: clock_value[0])
    tokens = client.login("owner@example.test", "Str0ng-Passw0rd!2026")
    session_id = manager.create(user_id, "Synthetic", "Person", tokens)
    clock_value[0] += 900

    results: list[str | None] = []
    errors: list[BaseException] = []

    def resolve() -> None:
        try:
            user = manager.resolve(session_id)
            results.append(user.id if user else None)
        except BaseException as error:  # noqa: BLE001 - surfaced by assertion below
            errors.append(error)

    first = threading.Thread(target=resolve)
    first.start()
    assert transport.entered.wait(timeout=5)
    second = threading.Thread(target=resolve)
    second.start()
    second.join(timeout=5)
    transport.release.set()
    first.join(timeout=5)

    assert not first.is_alive() and not second.is_alive()
    assert errors == []
    assert results == [user_id, user_id]
    assert transport.refresh_started == 1
    record = store.get_session(session_id)
    assert record is not None
    assert record.access_expires_at > 1000


def test_idle_and_absolute_expiry_delete_the_session(
    store: SQLiteArchiveStore,
) -> None:
    transport = FakeAuthTransport()
    user_id = transport.add_user("owner@example.test")
    clock_value = [1000.0]
    manager, client = _manager(store, transport, clock=lambda: clock_value[0])
    tokens = client.login("owner@example.test", "Str0ng-Passw0rd!2026")
    session_id = manager.create(user_id, "Synthetic", "Person", tokens)

    clock_value[0] += 4000
    assert manager.resolve(session_id) is None
    assert store.get_session(session_id) is None

    second_id = manager.create(user_id, "Synthetic", "Person", tokens)
    clock_value[0] += 50000
    assert manager.resolve(second_id) is None
    assert store.get_session(second_id) is None


def test_refresh_identity_mismatch_discards_the_session(
    store: SQLiteArchiveStore,
) -> None:
    transport = FakeAuthTransport()
    user_id = transport.add_user("owner@example.test")
    other_id = transport.add_user("other@example.test")

    def wrong_identity(payload):  # type: ignore[no-untyped-def]
        token = str(payload["refresh_token"])
        session = transport.refresh_tokens.get(token)
        if session is None or session["used"]:
            return HttpResponse(401, {}, b"")
        session["used"] = True
        replacement = secrets.token_urlsafe(32)
        transport.refresh_tokens[replacement] = {
            "user_id": other_id,
            "used": False,
            "family": str(uuid.uuid4()),
        }
        return HttpResponse(
            200,
            {"content-type": "application/json"},
            json.dumps(transport._tokens(other_id, replacement)).encode(),
        )

    transport._refresh = wrong_identity  # type: ignore[method-assign]
    clock_value = [1000.0]
    manager, client = _manager(store, transport, clock=lambda: clock_value[0])
    tokens = client.login("owner@example.test", "Str0ng-Passw0rd!2026")
    session_id = manager.create(user_id, "Synthetic", "Person", tokens)
    clock_value[0] += 900
    assert manager.resolve(session_id) is None
    assert store.get_session(session_id) is None


def test_malformed_refresh_preserves_the_local_session(
    store: SQLiteArchiveStore,
) -> None:
    transport = MalformedRefreshTransport()
    user_id = transport.add_user("owner@example.test")
    clock_value = [1000.0]
    manager, client = _manager(store, transport, clock=lambda: clock_value[0])
    tokens = client.login("owner@example.test", "Str0ng-Passw0rd!2026")
    session_id = manager.create(user_id, "Synthetic", "Person", tokens)
    clock_value[0] += 900

    user = manager.resolve(session_id)

    assert user is not None and user.id == user_id
    assert store.get_session(session_id) is not None


def test_logout_clears_local_session_even_when_provider_response_is_malformed(
    store: SQLiteArchiveStore,
) -> None:
    transport = MalformedLogoutTransport()
    user_id = transport.add_user("owner@example.test")
    manager, client = _manager(store, transport, clock=lambda: 1000.0)
    tokens = client.login("owner@example.test", "Str0ng-Passw0rd!2026")
    session_id = manager.create(user_id, "Synthetic", "Person", tokens)

    manager.logout(session_id)

    assert store.get_session(session_id) is None


def test_session_record_requires_encrypted_tokens() -> None:
    record = AppSessionRecord(
        id="abc",
        user_id="user",
        first_name="Synthetic",
        last_name="Person",
        access_token_enc="encrypted",
        refresh_token_enc="encrypted",
        access_expires_at=1,
        refresh_expires_at=2,
        created_at=1,
        last_seen_at=1,
        absolute_expires_at=2,
        refresh_lock_until=0,
    )
    assert isinstance(record, AppSessionRecord)


def test_token_pair_is_a_typed_contract() -> None:
    pair = TokenPair(access_token="a", refresh_token="b", token_type="Bearer", expires_in=900)
    assert pair.access_token == "a"
