"""Server-side application sessions with encrypted provider-token storage.

Moxy keeps an opaque session identifier in Flask's signed cookie. Provider
tokens live only in D1, encrypted with AES-GCM. Refresh-token rotation is
serialized per application session with a short database lease so concurrent
requests cannot consume the same single-use refresh token.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from contacts.auth_client import (
    AuthClient,
    AuthClientError,
    AuthProtocolError,
    AuthResponseError,
    AuthUnavailableError,
    TokenPair,
)
from contacts.jwt_verifier import JwtVerificationError, JwtVerifier
from contacts.storage import AppSessionRecord, ArchiveStore

REFRESH_TOKEN_LIFETIME_SECONDS = 30 * 24 * 60 * 60
ACCESS_REFRESH_SKEW_SECONDS = 30
REFRESH_LOCK_SECONDS = 20
TOUCH_INTERVAL_SECONDS = 60
SESSION_ID_BYTES = 32


class SessionError(Exception):
    """Base class for application session failures."""


class SessionExpired(SessionError):
    """The session is unknown, idle-expired, or no longer refreshable."""


class SessionBusy(SessionError):
    """Another request currently holds the refresh lease."""


class SessionRefreshUnavailable(SessionError):
    """A refresh could not be completed because the provider is unavailable."""


class SessionConfigurationError(SessionError):
    """Session secrets or limits are missing or invalid."""


@dataclass(frozen=True, slots=True)
class SessionUser:
    id: str
    first_name: str
    last_name: str

    @property
    def display_name(self) -> str:
        return f"{self.first_name} {self.last_name}".strip()

    @property
    def first_display_name(self) -> str:
        return self.first_name or self.display_name or "there"


class TokenCipher:
    """Authenticated encryption for provider tokens stored in D1."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise SessionConfigurationError("The session encryption key must be 32 bytes.")
        self._aead = AESGCM(key)

    def encrypt(self, value: str) -> str:
        nonce = os.urandom(12)
        ciphertext = self._aead.encrypt(nonce, value.encode("utf-8"), b"moxy-session-v1")
        return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    def decrypt(self, value: str) -> str:
        try:
            payload = base64.urlsafe_b64decode(value.encode("ascii"))
            plaintext = self._aead.decrypt(payload[:12], payload[12:], b"moxy-session-v1")
            return plaintext.decode("utf-8")
        except (ValueError, TypeError, UnicodeDecodeError, binascii.Error, InvalidTag) as error:
            raise SessionExpired("The application session could not be read.") from error


def load_token_cipher(
    encoded_key: str | None,
    *,
    app_env: str,
    session_secret: str | None,
) -> TokenCipher:
    """Resolve the encryption key, failing closed in production."""
    if encoded_key:
        return TokenCipher(_decode_key(encoded_key))
    if app_env.casefold() == "production":
        raise SessionConfigurationError("SESSION_ENCRYPTION_KEY is required in production.")
    if not session_secret:
        raise SessionConfigurationError("A local session secret is required.")
    derived = hashlib.sha256(
        b"moxy-development-session-encryption:" + session_secret.encode("utf-8")
    ).digest()
    return TokenCipher(derived)


def _decode_key(encoded: str) -> bytes:
    text = encoded.strip()
    try:
        padded = text + "=" * (-len(text) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        decoded = b""
    if len(decoded) == 32:
        return decoded
    try:
        hex_decoded = bytes.fromhex(text)
    except ValueError as error:
        raise SessionConfigurationError(
            "SESSION_ENCRYPTION_KEY must be base64 or hex encoded 32 bytes."
        ) from error
    if len(hex_decoded) != 32:
        raise SessionConfigurationError("SESSION_ENCRYPTION_KEY must be 32 bytes after decoding.")
    return hex_decoded


class SessionManager:
    """Create, resolve, rotate, and revoke authenticated application sessions."""

    def __init__(
        self,
        store: ArchiveStore,
        cipher: TokenCipher,
        client: AuthClient,
        verifier: JwtVerifier,
        *,
        idle_timeout_seconds: int,
        absolute_timeout_seconds: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = store
        self._cipher = cipher
        self._client = client
        self._verifier = verifier
        self._idle_timeout = max(60, idle_timeout_seconds)
        self._absolute_timeout = max(self._idle_timeout, absolute_timeout_seconds)
        self._clock = clock

    def create(self, subject: str, first_name: str, last_name: str, tokens: TokenPair) -> str:
        """Create a session after login and return its opaque identifier."""
        now = int(self._clock())
        session_id = secrets.token_urlsafe(SESSION_ID_BYTES)
        record = AppSessionRecord(
            id=session_id,
            user_id=subject,
            first_name=first_name,
            last_name=last_name,
            access_token_enc=self._cipher.encrypt(tokens.access_token),
            refresh_token_enc=self._cipher.encrypt(tokens.refresh_token),
            access_expires_at=now + max(1, tokens.expires_in),
            refresh_expires_at=now + REFRESH_TOKEN_LIFETIME_SECONDS,
            created_at=now,
            last_seen_at=now,
            absolute_expires_at=now + self._absolute_timeout,
            refresh_lock_until=0,
        )
        self._store.create_session(record)
        return session_id

    def resolve(self, session_id: str | None) -> SessionUser | None:
        """Return the authenticated identity for a live session, if any."""
        if not session_id:
            return None
        record = self._store.get_session(session_id)
        if record is None:
            return None
        now = int(self._clock())
        if self._is_expired(record, now):
            self._store.delete_session(session_id)
            return None
        if now >= record.access_expires_at - ACCESS_REFRESH_SKEW_SECONDS:
            try:
                record = self._refresh(record, now)
            except SessionExpired:
                return None
            except (SessionBusy, SessionRefreshUnavailable):
                # The established application session remains authoritative for
                # local authorization; refresh is retried on a later request.
                pass
        if now - record.last_seen_at >= TOUCH_INTERVAL_SECONDS:
            self._store.touch_session(record.id, now)
        return SessionUser(
            id=record.user_id,
            first_name=record.first_name,
            last_name=record.last_name,
        )

    def get_record(self, session_id: str | None) -> AppSessionRecord | None:
        if not session_id:
            return None
        return self._store.get_session(session_id)

    def logout(self, session_id: str | None) -> None:
        """Best-effort provider revocation followed by unconditional local removal."""
        record = self.get_record(session_id)
        if record is None:
            return
        try:
            refresh_token = self._cipher.decrypt(record.refresh_token_enc)
            self._client.logout(refresh_token)
        except (SessionError, AuthClientError):
            # Local invalidation must not depend on provider availability.
            pass
        self._store.delete_session(record.id)

    def logout_all(self, session_id: str | None) -> bool:
        """Revoke provider sessions and every local session for the user.

        Returns whether the provider confirmed revocation. Local sessions are
        always removed.
        """
        record = self.get_record(session_id)
        if record is None:
            return False
        remote_revoked = False
        try:
            access_token = self._access_token_for_remote(record)
            self._client.logout_all(access_token)
            remote_revoked = True
        except (SessionError, AuthClientError):
            remote_revoked = False
        self._store.delete_user_sessions(record.user_id)
        return remote_revoked

    def _access_token_for_remote(self, record: AppSessionRecord) -> str:
        now = int(self._clock())
        if now >= record.access_expires_at - ACCESS_REFRESH_SKEW_SECONDS:
            record = self._refresh(record, now)
        return self._cipher.decrypt(record.access_token_enc)

    def _is_expired(self, record: AppSessionRecord, now: int) -> bool:
        if now >= record.absolute_expires_at:
            return True
        if now >= record.refresh_expires_at:
            return True
        return now - record.last_seen_at > self._idle_timeout

    def _refresh(self, record: AppSessionRecord, now: int) -> AppSessionRecord:
        if not self._store.try_acquire_refresh_lock(record.id, now, now + REFRESH_LOCK_SECONDS):
            latest = self._store.get_session(record.id)
            if latest is None:
                raise SessionExpired("The application session is gone.")
            if now < latest.access_expires_at - ACCESS_REFRESH_SKEW_SECONDS:
                return latest
            raise SessionBusy("A refresh is already in progress.")

        deleted = False
        try:
            latest = self._store.get_session(record.id)
            if latest is None:
                deleted = True
                raise SessionExpired("The application session is gone.")
            if now < latest.access_expires_at - ACCESS_REFRESH_SKEW_SECONDS:
                return latest
            try:
                refresh_token = self._cipher.decrypt(latest.refresh_token_enc)
            except SessionError:
                deleted = True
                self._store.delete_session(latest.id)
                raise
            try:
                tokens = self._client.refresh(refresh_token)
            except AuthResponseError as error:
                if error.status == 401:
                    deleted = True
                    self._store.delete_session(latest.id)
                    raise SessionExpired("The provider session is no longer valid.") from error
                raise SessionRefreshUnavailable("Refresh failed.") from error
            except (AuthProtocolError, AuthUnavailableError) as error:
                raise SessionRefreshUnavailable("Refresh is unavailable.") from error

            try:
                verified = self._verifier.verify(tokens.access_token)
            except JwtVerificationError as error:
                deleted = True
                self._store.delete_session(latest.id)
                raise SessionExpired("The refreshed token is not trustworthy.") from error
            if verified.subject != latest.user_id:
                deleted = True
                self._store.delete_session(latest.id)
                raise SessionExpired("The refreshed token belongs to another identity.")

            updated = self._store.update_session_tokens(
                latest.id,
                access_token_enc=self._cipher.encrypt(tokens.access_token),
                refresh_token_enc=self._cipher.encrypt(tokens.refresh_token),
                access_expires_at=verified.expires_at,
                refresh_expires_at=now + REFRESH_TOKEN_LIFETIME_SECONDS,
                last_seen_at=now,
                first_name=latest.first_name,
                last_name=latest.last_name,
            )
            if not updated:
                deleted = True
                raise SessionExpired("The application session is gone.")
            refreshed = self._store.get_session(latest.id)
            if refreshed is None:
                deleted = True
                raise SessionExpired("The application session is gone.")
            return refreshed
        finally:
            if not deleted:
                self._store.release_refresh_lock(record.id)
