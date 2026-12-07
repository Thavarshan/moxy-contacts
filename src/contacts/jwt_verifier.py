"""Independent EdDSA access-token verification against the provider's JWKS.

Tokens are verified locally with a maintained JWT library. The verifier pins the
EdDSA algorithm, validates the issuer, audience, expiry, issued-at time, subject,
and key identifier, caches public keys for a bounded period, and refreshes the
cache when a new key identifier appears.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import jwt

ALGORITHM = "EdDSA"
DEFAULT_JWKS_TTL_SECONDS = 300.0
DEFAULT_MIN_REFRESH_SECONDS = 30.0
MAX_TOKEN_CHARS = 32_768


class JwtVerificationError(Exception):
    """An access token could not be trusted; callers must fail closed."""


class JwksUnavailableError(JwtVerificationError):
    """Public signing keys could not be fetched or parsed."""


@dataclass(frozen=True, slots=True)
class VerifiedToken:
    subject: str
    expires_at: int
    issued_at: int
    token_id: str


class JwksCache:
    """Bounded in-memory cache of Ed25519 public keys keyed by ``kid``."""

    def __init__(
        self,
        fetcher: Callable[[], Mapping[str, Any]],
        *,
        ttl_seconds: float = DEFAULT_JWKS_TTL_SECONDS,
        min_refresh_seconds: float = DEFAULT_MIN_REFRESH_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetcher = fetcher
        self._ttl_seconds = max(1.0, ttl_seconds)
        self._min_refresh_seconds = max(0.0, min_refresh_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, Any] = {}
        self._fetched_at = 0.0

    def get_key(self, kid: str) -> Any:
        """Return a key for ``kid``, refreshing once for unknown identifiers."""
        with self._lock:
            now = self._clock()
            if kid in self._keys and now - self._fetched_at < self._ttl_seconds:
                return self._keys[kid]
            if now - self._fetched_at < self._min_refresh_seconds and self._keys:
                raise JwtVerificationError("Unknown signing key")
            self._refresh(now)
            key = self._keys.get(kid)
            if key is None:
                raise JwtVerificationError("Unknown signing key")
            return key

    def _refresh(self, now: float) -> None:
        try:
            document = self._fetcher()
        except Exception as error:
            raise JwksUnavailableError("Signing keys are unavailable") from error
        keys = document.get("keys")
        if not isinstance(keys, list) or not keys:
            raise JwksUnavailableError("Signing keys are unavailable")
        parsed: dict[str, Any] = {}
        for entry in keys:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("kty") != "OKP" or entry.get("crv") != "Ed25519":
                continue
            if entry.get("alg") not in (None, ALGORITHM):
                continue
            if entry.get("use") not in (None, "sig"):
                continue
            kid = entry.get("kid")
            if not isinstance(kid, str) or not kid:
                continue
            try:
                parsed[kid] = jwt.PyJWK(dict(entry), algorithm=ALGORITHM).key
            except (jwt.PyJWTError, ValueError, TypeError):
                continue
        if not parsed:
            raise JwksUnavailableError("Signing keys are unavailable")
        self._keys = parsed
        self._fetched_at = now


class JwtVerifier:
    """Verify provider access tokens without trusting browser-supplied identity."""

    def __init__(
        self,
        issuer: str,
        audience: str,
        jwks: JwksCache,
        *,
        leeway_seconds: int = 0,
    ) -> None:
        self.issuer = issuer
        self.audience = audience
        self.jwks = jwks
        self.leeway_seconds = max(0, leeway_seconds)

    def verify(self, token: str) -> VerifiedToken:
        """Validate a token and return its authoritative subject and timestamps."""
        if not token or len(token) > MAX_TOKEN_CHARS:
            raise JwtVerificationError("Malformed access token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as error:
            raise JwtVerificationError("Malformed access token") from error
        if header.get("alg") != ALGORITHM:
            raise JwtVerificationError("Unexpected signing algorithm")
        if "typ" in header and header.get("typ") != "JWT":
            raise JwtVerificationError("Unexpected token type")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise JwtVerificationError("Missing key identifier")

        key = self.jwks.get_key(kid)
        try:
            payload = jwt.decode(
                token,
                key,
                algorithms=[ALGORITHM],
                issuer=self.issuer,
                audience=self.audience,
                leeway=self.leeway_seconds,
                options={
                    "require": ["sub", "iss", "aud", "iat", "exp", "jti"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except jwt.PyJWTError as error:
            raise JwtVerificationError("Invalid access token") from error

        subject = payload.get("sub")
        expires_at = payload.get("exp")
        issued_at = payload.get("iat")
        token_id = payload.get("jti")
        if not isinstance(subject, str) or not isinstance(token_id, str) or not token_id:
            raise JwtVerificationError("Invalid access token claims")
        if not isinstance(expires_at, int) or not isinstance(issued_at, int):
            raise JwtVerificationError("Invalid access token claims")
        try:
            canonical_subject = str(uuid.UUID(subject))
        except (ValueError, AttributeError) as error:
            raise JwtVerificationError("Invalid access token subject") from error
        if canonical_subject != subject.casefold():
            raise JwtVerificationError("Invalid access token subject")
        return VerifiedToken(
            subject=canonical_subject,
            expires_at=expires_at,
            issued_at=issued_at,
            token_id=token_id,
        )
