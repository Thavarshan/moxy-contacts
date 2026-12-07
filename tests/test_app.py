"""Flask page, authentication, security, and archive flow tests."""

from __future__ import annotations

import re
import sqlite3
from io import BytesIO
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from contacts.app import create_app
from contacts.archive import ContactArchive
from contacts.auth_client import AuthClient
from contacts.storage import SQLiteArchiveStore
from tests.auth_support import JWKS_URL, FakeAuthTransport
from tests.conftest import (
    OTHER_OWNER,
    PASSWORD,
    login,
    register_and_login,
)

FIXTURE = Path(__file__).parent / "fixtures" / "iphone_style.vcf"
CARD = FIXTURE.read_bytes()


def csrf(client: FlaskClient, path: str = "/login") -> str:
    client.get(path)
    with client.session_transaction() as session:
        return str(session["csrf_token"])


@pytest.fixture
def owner(client: FlaskClient, provider: FakeAuthTransport) -> str:
    return register_and_login(client, provider, "owner@example.test")


def expire_access_token(store: SQLiteArchiveStore, client: FlaskClient) -> None:
    with client.session_transaction() as flask_session:
        session_id = str(flask_session["app_session_id"])
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            "UPDATE app_sessions SET access_expires_at = 0 WHERE id = ?",
            (session_id,),
        )


def test_anonymous_visitors_are_redirected_to_sign_in(client: FlaskClient) -> None:
    for path in ("/", "/contacts", "/contacts/new", "/archive/backup.zip"):
        response = client.get(path)
        assert response.status_code == 302
        assert "/login" in response.headers["Location"]

    spoofed = client.get(
        "/",
        headers={
            "Cf-Access-User-Email": "owner@example.test",
            "X-Forwarded-User": "owner@example.test",
        },
    )
    assert spoofed.status_code == 302
    assert "/login" in spoofed.headers["Location"]
    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200
    assert client.get("/css/style.css").status_code == 200
    assert client.get("/js/contact-editor.js").status_code == 200
    assert client.get("/healthz").json == {"status": "ok"}


def test_home_is_discreet_even_when_archive_contains_contacts(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    archive.import_vcards(owner, CARD)

    response = client.get("/")

    assert response.status_code == 200
    assert b"Import a vCard" in response.data
    assert b"Search the archive" in response.data
    assert b"Browse the archive" in response.data
    assert b"Dr. Zo" not in response.data
    assert b"zoe.work@example.test" not in response.data


def test_browse_only_shows_contacts_after_explicit_visit(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    archive.import_vcards(owner, CARD)

    response = client.get("/contacts")

    assert response.status_code == 200
    assert b"Dr. Zo\xc3\xab S. Koda" in response.data
    assert b"Browse contacts" in response.data


def test_search_results_are_deliberate_and_use_casefolded_text(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    archive.import_vcards(owner, CARD)

    response = client.get("/search", query_string={"q": "ZOË"})

    assert response.status_code == 200
    assert b"Dr. Zo\xc3\xab S. Koda" in response.data
    assert b"zoe.work@example.test" not in client.get("/").data


def test_import_reports_good_entries_and_malformed_entries(client: FlaskClient, owner: str) -> None:
    bad = b"BEGIN:VCARD\nVERSION:3.0\nFN:Broken contact\n"
    response = client.post(
        "/contacts/import",
        data={
            "csrf_token": csrf(client),
            "file": (BytesIO(CARD), "selected-contacts.vcf"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert b"contact imported" in response.data
    assert b"original vCards are retained exactly" in response.data

    response = client.post(
        "/contacts/import",
        data={
            "csrf_token": csrf(client),
            "file": (BytesIO(CARD), "mixed.vcf"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"exact duplicate" in response.data

    response = client.post(
        "/contacts/import",
        data={
            "csrf_token": csrf(client),
            "file": (BytesIO(CARD + bad), "mixed-with-error.vcf"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"incomplete" in response.data
    assert b"Broken contact" not in response.data


def test_invalid_upload_is_rejected_without_echoing_its_content(
    client: FlaskClient, owner: str
) -> None:
    secretish = b"BEGIN:VCARD\nNOTE:private random note\nEND:VCARD\n"
    response = client.post(
        "/contacts/import",
        data={
            "csrf_token": csrf(client),
            "file": (BytesIO(secretish), "not-a-contact.vcf"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert b"formatted name" in response.data
    assert b"private random note" not in response.data


def test_create_view_edit_export_and_reimport_round_trip(
    client: FlaskClient, archive: ContactArchive, owner: str, tmp_path: Path
) -> None:
    create = client.post(
        "/contacts/new",
        data={"csrf_token": csrf(client), "vcard": CARD.decode("utf-8")},
    )
    assert create.status_code == 302
    contact_id = archive.list_contacts(owner)[0].id

    edit_page = client.get(f"/contacts/{contact_id}/edit")
    assert edit_page.status_code == 200
    edited = CARD.replace(b"Keep this unknown value", b"Updated custom data")
    update = client.post(
        f"/contacts/{contact_id}/edit",
        data={"csrf_token": csrf(client), "vcard": edited.decode("utf-8")},
    )
    assert update.status_code == 302

    exported = client.get(f"/contacts/{contact_id}/export.vcf")
    assert exported.status_code == 200
    assert exported.data == edited
    assert "private" in exported.headers["Cache-Control"]
    assert "no-store" in exported.headers["Cache-Control"]

    other_store = SQLiteArchiveStore(tmp_path / "round-trip.sqlite3")
    other_archive = ContactArchive(other_store)
    restored = other_archive.import_vcards(owner, exported.data)
    assert restored.imported_count == 1
    returned = other_archive.export_contact(owner, restored.contact_ids[0])
    assert returned == edited


def test_contact_detail_shows_unknown_data_safely_and_original_is_available(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    contact_id = archive.import_vcards(owner, CARD).contact_ids[0]

    detail = client.get(f"/contacts/{contact_id}")
    original = client.get(f"/contacts/{contact_id}/original.vcf")

    assert detail.status_code == 200
    assert b"X-CUSTOM-PROPERTY" in detail.data
    assert b"Keep this unknown value" in detail.data
    assert original.data == CARD
    assert "private" in original.headers["Cache-Control"]


def test_embedded_photo_is_served_only_through_private_contact_route(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    contact_id = archive.import_vcards(owner, CARD).contact_ids[0]

    response = client.get(f"/contacts/{contact_id}/photo")

    assert response.status_code == 200
    assert response.content_type == "image/jpeg"
    assert response.data.startswith(b"\xff\xd8\xff")
    assert "no-store" in response.headers["Cache-Control"]


def test_confirmed_delete_removes_record_from_browse_search_and_export(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    contact_id = archive.import_vcards(owner, CARD).contact_ids[0]
    confirm = client.get(f"/contacts/{contact_id}/delete")
    deleted = client.post(
        f"/contacts/{contact_id}/delete",
        data={"csrf_token": csrf(client), "confirm": "yes"},
    )

    assert confirm.status_code == 200
    assert b"does not remove anything from your iPhone or iCloud" in confirm.data
    assert deleted.status_code == 302
    assert client.get(f"/contacts/{contact_id}/export.vcf").status_code == 404
    assert client.get("/search?q=zoe").status_code == 200
    assert b"Dr. Zo" not in client.get("/contacts").data


def test_backup_is_downloaded_as_private_zip_and_restore_skips_duplicates(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    archive.import_vcards(owner, CARD)
    backup = client.get("/archive/backup.zip")
    assert backup.status_code == 200
    assert backup.data.startswith(b"PK\x03\x04")
    assert "attachment" in backup.headers["Content-Disposition"]
    assert "no-store" in backup.headers["Cache-Control"]

    restored = client.post(
        "/archive/restore",
        data={
            "csrf_token": csrf(client),
            "file": (BytesIO(backup.data), "moxy-backup.zip"),
        },
        content_type="multipart/form-data",
    )
    assert restored.status_code == 200
    assert b"exact duplicate" in restored.data
    assert len(archive.list_contacts(owner)) == 1


def test_all_mutations_require_csrf_and_methods_keep_http_error_statuses(
    client: FlaskClient, owner: str
) -> None:
    missing_csrf = client.post(
        "/contacts/import",
        data={"file": (BytesIO(CARD), "selected.vcf")},
        content_type="multipart/form-data",
    )
    unsupported = client.put("/contacts/import")
    not_found = client.get("/no-such-page")

    assert missing_csrf.status_code == 400
    assert unsupported.status_code == 405
    assert not_found.status_code == 404
    assert b"405" in unsupported.data


def test_public_assets_have_public_cache_but_contact_data_never_does(
    client: FlaskClient, archive: ContactArchive, owner: str
) -> None:
    contact_id = archive.import_vcards(owner, CARD).contact_ids[0]

    asset = client.get("/css/style.css")
    contact = client.get(f"/contacts/{contact_id}/export.vcf")

    assert asset.status_code == 200
    assert "public" in asset.headers["Cache-Control"]
    assert "private" in contact.headers["Cache-Control"]
    assert "no-store" in contact.headers["Cache-Control"]


def test_registration_verification_and_login_flow(
    client: FlaskClient, provider: FakeAuthTransport
) -> None:
    token = csrf(client, "/register")
    response = client.post(
        "/register",
        data={
            "csrf_token": token,
            "first_name": "Synthetic",
            "last_name": "Person",
            "email": "new@example.test",
            "phone": "+14155552671",
            "date_of_birth": "1990-01-02",
            "password": PASSWORD,
            "password_confirmation": PASSWORD,
        },
    )
    assert response.status_code == 200
    assert b"Check your email" in response.data
    assert provider.by_email["new@example.test"].email_verified_at is None

    token = csrf(client, "/login")
    unverified = client.post(
        "/login",
        data={"csrf_token": token, "email": "new@example.test", "password": PASSWORD},
    )
    assert unverified.status_code == 200
    assert b"Verify your email address" in unverified.data

    verification = provider.latest_verification_token("new@example.test")
    token = csrf(client, f"/verify-email?token={verification}")
    verified = client.post("/verify-email", data={"csrf_token": token, "token": verification})
    assert verified.status_code == 302
    assert "/login?verified=1" in verified.headers["Location"]

    login(client, provider, "new@example.test")
    assert client.get("/").status_code == 200


def test_registration_validation_and_duplicate_email(
    client: FlaskClient, provider: FakeAuthTransport
) -> None:
    provider.add_user("taken@example.test")
    token = csrf(client, "/register")
    short_password = client.post(
        "/register",
        data={
            "csrf_token": token,
            "first_name": "Synthetic",
            "last_name": "Person",
            "email": "taken@example.test",
            "phone": "+14155552671",
            "date_of_birth": "1990-01-02",
            "password": "short",
            "password_confirmation": "short",
        },
    )
    assert short_password.status_code == 400
    assert b"between 12 and 128 characters" in short_password.data

    token = csrf(client, "/register")
    duplicate = client.post(
        "/register",
        data={
            "csrf_token": token,
            "first_name": "Synthetic",
            "last_name": "Person",
            "email": "taken@example.test",
            "phone": "+14155552671",
            "date_of_birth": "1990-01-02",
            "password": PASSWORD,
            "password_confirmation": PASSWORD,
        },
    )
    assert duplicate.status_code == 409
    assert b"already exists" in duplicate.data


def test_login_errors_are_safe_and_validation_errors_are_clear(
    client: FlaskClient, provider: FakeAuthTransport
) -> None:
    provider.add_user("inactive@example.test", active=False)
    provider.add_user("raw@example.test", verified=False)

    token = csrf(client)
    wrong = client.post(
        "/login",
        data={"csrf_token": token, "email": "missing@example.test", "password": "wrong"},
    )
    assert wrong.status_code == 200
    assert b"email or password is incorrect" in wrong.data
    assert b"missing@example.test" not in wrong.data

    token = csrf(client)
    inactive = client.post(
        "/login",
        data={"csrf_token": token, "email": "inactive@example.test", "password": PASSWORD},
    )
    assert inactive.status_code == 200
    assert b"inactive" in inactive.data

    token = csrf(client)
    unverified = client.post(
        "/login",
        data={"csrf_token": token, "email": "raw@example.test", "password": PASSWORD},
    )
    assert unverified.status_code == 200
    assert b"Verify your email" in unverified.data

    token = csrf(client)
    missing_fields = client.post("/login", data={"csrf_token": token})
    assert missing_fields.status_code == 400
    assert b"Enter your email address and password" in missing_fields.data


def test_invalid_verification_tokens_fail_without_leaking_details(
    client: FlaskClient,
) -> None:
    missing = client.get("/verify-email")
    short = client.get("/verify-email?token=too-short")
    token = csrf(client, "/verify-email?token=invalid-but-long-enough-token")
    invalid = client.post(
        "/verify-email",
        data={"csrf_token": token, "token": "invalid-but-long-enough-token"},
    )

    assert missing.status_code == 400
    assert short.status_code == 400
    assert invalid.status_code == 400
    assert b"invalid or incomplete" in short.data


def test_expired_access_token_is_refreshed_transparently(
    client: FlaskClient,
    provider: FakeAuthTransport,
    store: SQLiteArchiveStore,
    owner: str,
) -> None:
    expire_access_token(store, client)

    response = client.get("/")

    assert response.status_code == 200
    assert provider.refresh_started == 1
    assert provider.refresh_finished == 1


def test_temporary_provider_failure_does_not_destroy_the_local_session(
    client: FlaskClient,
    provider: FakeAuthTransport,
    store: SQLiteArchiveStore,
    owner: str,
) -> None:
    expire_access_token(store, client)
    provider.fail_next = "unavailable"

    response = client.get("/")

    assert response.status_code == 200
    with client.session_transaction() as flask_session:
        session_id = str(flask_session["app_session_id"])
    assert store.get_session(session_id) is not None
    assert provider.refresh_started == 0

    recovered = client.get("/")
    assert recovered.status_code == 200
    assert provider.refresh_started == 1


def test_revoked_refresh_token_ends_the_application_session(
    client: FlaskClient,
    provider: FakeAuthTransport,
    store: SQLiteArchiveStore,
    owner: str,
) -> None:
    provider.refresh_tokens.clear()
    expire_access_token(store, client)

    response = client.get("/")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
    with client.session_transaction() as flask_session:
        assert "app_session_id" not in flask_session


def test_logout_and_logout_all_clear_local_sessions(
    app: Flask, client: FlaskClient, provider: FakeAuthTransport, owner: str
) -> None:
    token = csrf(client)
    response = client.post("/logout", data={"csrf_token": token})
    assert response.status_code == 302
    assert client.get("/").status_code == 302
    assert provider.refresh_tokens == {}

    second = app.test_client()
    second_owner = register_and_login(second, provider, "second@example.test")
    assert second_owner
    token = csrf(second)
    response = second.post("/logout-all", data={"csrf_token": token})
    assert response.status_code == 302
    assert "logged_out=all" in response.headers["Location"]
    assert second.get("/").status_code == 302
    assert provider.refresh_tokens == {}


def test_cross_user_contact_access_is_denied(
    app: Flask,
    client: FlaskClient,
    provider: FakeAuthTransport,
    archive: ContactArchive,
    owner: str,
) -> None:
    contact_id = archive.import_vcards(owner, CARD).contact_ids[0]
    second = app.test_client()
    register_and_login(second, provider, "second@example.test")

    assert second.get("/").status_code == 200
    assert second.get("/contacts").status_code == 200
    assert b"Dr. Zo" not in second.get("/contacts").data
    assert second.get(f"/contacts/{contact_id}").status_code == 404
    assert second.get(f"/contacts/{contact_id}/export.vcf").status_code == 404
    assert second.get(f"/contacts/{contact_id}/original.vcf").status_code == 404
    token = csrf(second)
    assert (
        second.post(
            f"/contacts/{contact_id}/delete",
            data={"csrf_token": token, "confirm": "yes"},
        ).status_code
        == 404
    )
    assert archive.get_contact(owner, contact_id) is not None


def test_backup_and_restore_are_scoped_to_the_signed_in_owner(
    app: Flask,
    client: FlaskClient,
    provider: FakeAuthTransport,
    archive: ContactArchive,
    owner: str,
) -> None:
    archive.import_vcards(owner, CARD)
    second = app.test_client()
    second_owner = register_and_login(second, provider, "second@example.test")

    second_backup = second.get("/archive/backup.zip")
    assert second_backup.status_code == 200
    assert b"PK\x03\x04" in second_backup.data
    assert len(archive.list_contacts(second_owner)) == 0
    assert len(archive.list_contacts(owner)) == 1

    mine = client.get("/archive/backup.zip")
    token = csrf(second)
    restored = second.post(
        "/archive/restore",
        data={
            "csrf_token": token,
            "file": (BytesIO(mine.data), "other-backup.zip"),
        },
        content_type="multipart/form-data",
    )
    assert restored.status_code == 200
    assert len(archive.list_contacts(second_owner)) == 1
    assert len(archive.list_contacts(owner)) == 1


def test_production_without_a_d1_binding_fails_closed(tmp_path: Path) -> None:
    app = create_app(
        {
            "APP_ENV": "production",
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "SESSION_ENCRYPTION_KEY": "a" * 43,
        },
        local_database_path=tmp_path / "not-used.sqlite3",
    )
    response = app.test_client().get(
        "/",
        headers={"Cf-Access-User-Email": "owner@example.test"},
        environ_overrides={"workers.env": {"APP_ENV": "production", "SESSION_SECRET": "secret"}},
    )

    assert response.status_code == 503
    assert b"not configured yet" in response.data


def test_production_without_session_secret_stays_closed_with_a_database(
    store: SQLiteArchiveStore,
) -> None:
    app = create_app({"APP_ENV": "production", "TESTING": True}, store=store)
    response = app.test_client().get(
        "/",
        headers={"Cf-Access-User-Email": "owner@example.test"},
        environ_overrides={"workers.env": {"APP_ENV": "production", "DB": object()}},
    )

    assert response.status_code == 503
    assert b"private archive is not ready" in response.data.lower()


def test_production_cookies_are_secure_and_no_content_is_logged(
    store: SQLiteArchiveStore,
    provider: FakeAuthTransport,
    auth_client: AuthClient,
    caplog,
) -> None:
    app: Flask = create_app(
        {
            "APP_ENV": "production",
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "SESSION_ENCRYPTION_KEY": "a" * 43,
            "AUTH_BASE_URL": "https://auth.test",
            "AUTH_ISSUER": "https://auth.thavarshan.com",
            "AUTH_AUDIENCE": "auth.thavarshan.com",
            "AUTH_JWKS_URL": JWKS_URL,
            "AUTH_CLIENT": auth_client,
        },
        store=store,
    )
    app.extensions["moxy_legacy_ownership_ready"] = True
    client = app.test_client()
    base_url = "https://local.test"
    login_page = client.get("/login", base_url=base_url)
    assert "Secure" in login_page.headers["Set-Cookie"]
    assert "HttpOnly" in login_page.headers["Set-Cookie"]
    assert "SameSite=Lax" in login_page.headers["Set-Cookie"]

    provider.add_user("secure@example.test")
    match = re.search(r'name="csrf_token" value="([^"]+)"', login_page.get_data(as_text=True))
    assert match is not None
    token = match.group(1)
    logged_in = client.post(
        "/login",
        base_url=base_url,
        data={"csrf_token": token, "email": "secure@example.test", "password": PASSWORD},
    )
    assert logged_in.status_code == 302
    contact_id = (
        ContactArchive(store)
        .import_vcards(provider.by_email["secure@example.test"].id, CARD)
        .contact_ids[0]
    )
    response = client.get(f"/contacts/{contact_id}", base_url=base_url)

    assert response.status_code == 200
    assert "no-store" in response.headers["Cache-Control"]
    assert "Dr. Zoë S. Koda" not in caplog.text
    assert PASSWORD not in caplog.text


def test_authenticated_user_uses_their_own_archive_not_the_legacy_owner(
    client: FlaskClient,
    provider: FakeAuthTransport,
    archive: ContactArchive,
    owner: str,
) -> None:
    archive.import_vcards(OTHER_OWNER, CARD)

    assert client.get("/contacts").status_code == 200
    assert b"Dr. Zo" not in client.get("/contacts").data
