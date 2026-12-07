"""Synthetic archive and authentication fixtures."""

from __future__ import annotations

import base64
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from contacts.app import create_app
from contacts.archive import ContactArchive
from contacts.auth_client import AuthClient
from contacts.storage import SQLiteArchiveStore
from tests.auth_support import JWKS_URL, FakeAuthTransport

OWNER = "118d40af-a1e9-4d03-b4b1-35f77e6dac10"
OTHER_OWNER = "c0fd8df2-7ccc-47e7-a6f0-06d6a75d16a1"
PASSWORD = "Str0ng-Passw0rd!2026"


@pytest.fixture
def provider() -> FakeAuthTransport:
    return FakeAuthTransport()


@pytest.fixture
def store(tmp_path: Path) -> SQLiteArchiveStore:
    return SQLiteArchiveStore(tmp_path / "archive.sqlite3")


@pytest.fixture
def archive(store: SQLiteArchiveStore) -> ContactArchive:
    return ContactArchive(store)


@pytest.fixture
def auth_client(provider: FakeAuthTransport) -> AuthClient:
    return AuthClient("https://auth.test", JWKS_URL, transport=provider)


@pytest.fixture
def app(store: SQLiteArchiveStore, auth_client: AuthClient) -> Iterator[Flask]:
    application = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret",
            "APP_ENV": "development",
            "SESSION_ENCRYPTION_KEY": base64.urlsafe_b64encode(os.urandom(32)).decode(),
            "AUTH_BASE_URL": "https://auth.test",
            "AUTH_ISSUER": "https://auth.thavarshan.com",
            "AUTH_AUDIENCE": "auth.thavarshan.com",
            "AUTH_JWKS_URL": JWKS_URL,
            "AUTH_CLIENT": auth_client,
            "LEGACY_OWNER_USER_ID": OWNER,
        },
        store=store,
    )
    application.extensions["moxy_legacy_ownership_ready"] = True
    yield application


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


def csrf_token(client: FlaskClient, path: str = "/login") -> str:
    response = client.get(path)
    assert response.status_code == 200
    with client.session_transaction() as session:
        return str(session["csrf_token"])


def login(
    client: FlaskClient,
    provider: FakeAuthTransport,
    email: str,
    *,
    password: str = PASSWORD,
) -> str:
    user_id = provider.by_email[email.casefold()].id
    token = csrf_token(client, "/login")
    response = client.post(
        "/login",
        data={"csrf_token": token, "email": email, "password": password},
    )
    assert response.status_code == 302, response.data
    return user_id


def register_and_login(
    client: FlaskClient,
    provider: FakeAuthTransport,
    email: str,
    *,
    password: str = PASSWORD,
    first_name: str = "Synthetic",
    last_name: str = "Person",
) -> str:
    user_id = provider.add_user(
        email,
        password,
        first_name=first_name,
        last_name=last_name,
    )
    login(client, provider, email, password=password)
    return user_id
