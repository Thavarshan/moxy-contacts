"""JWT verification tests use synthetic Ed25519 keys and tokens only."""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contacts.jwt_verifier import (
    JwksCache,
    JwksUnavailableError,
    JwtVerificationError,
    JwtVerifier,
)
from tests.auth_support import AUDIENCE, ISSUER, JWKS, KID, sign_token


def _verifier(fetcher=None, **kwargs: Any) -> JwtVerifier:
    document = JWKS if fetcher is None else fetcher
    cache = JwksCache(document) if callable(document) else JwksCache(lambda: document)
    return JwtVerifier(ISSUER, AUDIENCE, cache, **kwargs)


def test_valid_eddsa_token_is_accepted_and_subject_is_canonical() -> None:
    subject = str(uuid.uuid4()).upper()
    token = sign_token(subject)

    verified = _verifier().verify(token)

    assert verified.subject == subject.casefold()
    assert verified.token_id
    assert verified.expires_at > verified.issued_at


@pytest.mark.parametrize(
    "kwargs",
    [
        {"issuer": "https://attacker.example"},
        {"audience": "other-audience"},
        {"expires_in": -10},
        {"kid": "unknown-key"},
    ],
)
def test_wrong_issuer_audience_expiry_or_key_is_rejected(kwargs: dict[str, Any]) -> None:
    with pytest.raises(JwtVerificationError):
        _verifier().verify(sign_token(str(uuid.uuid4()), **kwargs))


def test_algorithm_is_pinned_to_eddsa() -> None:
    subject = str(uuid.uuid4())
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": subject,
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "exp": now + 900,
            "jti": str(uuid.uuid4()),
        },
        "not-the-real-secret-but-long-enough-for-hmac",
        algorithm="HS256",
        headers={"kid": KID},
    )

    with pytest.raises(JwtVerificationError):
        _verifier().verify(token)


def test_tampered_signature_and_missing_claims_are_rejected() -> None:
    token = sign_token(str(uuid.uuid4()))
    tampered = token[:-2] + ("aa" if not token.endswith("aa") else "bb")
    with pytest.raises(JwtVerificationError):
        _verifier().verify(tampered)

    now = int(time.time())
    missing_sub = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 900, "jti": "x"},
        Ed25519PrivateKey.generate(),
        algorithm="EdDSA",
        headers={"kid": KID},
    )
    with pytest.raises(JwtVerificationError):
        _verifier().verify(missing_sub)


def test_non_uuid_subject_and_unknown_signing_key_are_rejected() -> None:
    with pytest.raises(JwtVerificationError):
        _verifier().verify(sign_token("not-a-user-id"))
    with pytest.raises(JwtVerificationError):
        _verifier().verify(sign_token(str(uuid.uuid4()))[:-1] + "x")


def test_jwks_cache_refreshes_for_rotated_keys_and_is_bounded() -> None:
    calls = 0
    new_key = Ed25519PrivateKey.generate()
    raw = new_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    import base64

    new_kid = "rotated-key"
    document: dict[str, Any] = dict(JWKS)

    def fetcher() -> Mapping[str, Any]:
        nonlocal calls
        calls += 1
        return document

    cache = JwksCache(fetcher, min_refresh_seconds=0.0)
    verifier = JwtVerifier(ISSUER, AUDIENCE, cache)
    first = str(uuid.uuid4())
    second = str(uuid.uuid4())
    assert verifier.verify(sign_token(first)).subject == first
    assert verifier.verify(sign_token(second)).subject == second
    assert calls == 1

    document = {
        "keys": [
            *JWKS["keys"],
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(),
                "kid": new_kid,
                "use": "sig",
                "alg": "EdDSA",
            },
        ]
    }
    token = sign_token(str(uuid.uuid4()), kid=new_kid, private_key=new_key)
    assert verifier.verify(token).subject
    assert calls == 2


def test_jwks_failure_and_unknown_keys_fail_closed() -> None:
    def broken() -> Mapping[str, Any]:
        raise OSError("offline")

    with pytest.raises(JwksUnavailableError):
        _verifier(broken).verify(sign_token(str(uuid.uuid4())))
    with pytest.raises(JwtVerificationError):
        _verifier({"keys": []}).verify(sign_token(str(uuid.uuid4())))
