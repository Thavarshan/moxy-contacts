"""Authentication workflows built on the central identity provider.

This module coordinates registration, email verification, login, session
resolution, and logout. Routes translate these domain failures into user-safe
messages; no provider internals leak to the browser.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from contacts.auth_client import (
    AuthClient,
    AuthProtocolError,
    AuthResponseError,
    AuthUnavailableError,
    RegistrationResult,
)
from contacts.jwt_verifier import JwtVerificationError, JwtVerifier
from contacts.sessions import SessionManager, SessionUser


class AuthenticationError(Exception):
    """Base class for safe authentication workflow failures."""

    message = "Authentication could not be completed."


class InvalidCredentials(AuthenticationError):
    message = "The email or password is incorrect."


class EmailNotVerified(AuthenticationError):
    message = "Verify your email address before signing in."


class AccountInactive(AuthenticationError):
    message = "This account is inactive."


class EmailAlreadyRegistered(AuthenticationError):
    message = "An account with this email address already exists."


class InvalidRegistration(AuthenticationError):
    message = "Check the registration details and try again."

    def __init__(self, fields: tuple[Mapping[str, str], ...] = ()) -> None:
        super().__init__()
        self.fields = fields


class InvalidVerificationToken(AuthenticationError):
    message = "This verification link is invalid, expired, or already used."


class ProviderUnavailable(AuthenticationError):
    message = "Authentication is temporarily unavailable. Try again in a moment."


class ProviderProtocolFailure(AuthenticationError):
    message = "Authentication could not be completed safely. Try signing in again."


@dataclass(frozen=True, slots=True)
class LoginResult:
    session_id: str
    user: SessionUser


class AuthenticationService:
    """Coordinate provider calls with Moxy's encrypted application sessions."""

    def __init__(
        self,
        client: AuthClient,
        verifier: JwtVerifier,
        sessions: SessionManager,
    ) -> None:
        self._client = client
        self._verifier = verifier
        self._sessions = sessions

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
        try:
            return self._client.register(
                first_name=first_name,
                last_name=last_name,
                email=email,
                phone=phone,
                password=password,
                date_of_birth=date_of_birth,
            )
        except AuthResponseError as error:
            if error.code == "email_in_use":
                raise EmailAlreadyRegistered from error
            if error.code == "validation_error":
                raise InvalidRegistration(error.fields) from error
            raise ProviderUnavailable from error
        except (AuthUnavailableError, AuthProtocolError) as error:
            raise ProviderUnavailable from error

    def verify_email(self, token: str) -> None:
        try:
            self._client.verify_email(token)
        except AuthResponseError as error:
            if error.code == "invalid_verification_token":
                raise InvalidVerificationToken from error
            raise ProviderUnavailable from error
        except (AuthUnavailableError, AuthProtocolError) as error:
            raise ProviderUnavailable from error

    def login(self, email: str, password: str) -> LoginResult:
        try:
            tokens = self._client.login(email, password)
        except AuthResponseError as error:
            if error.status == 401 or error.code == "invalid_credentials":
                raise InvalidCredentials from error
            if error.code == "email_not_verified":
                raise EmailNotVerified from error
            if error.code == "account_inactive":
                raise AccountInactive from error
            raise ProviderUnavailable from error
        except (AuthUnavailableError, AuthProtocolError) as error:
            raise ProviderUnavailable from error

        try:
            verified = self._verifier.verify(tokens.access_token)
        except JwtVerificationError as error:
            raise ProviderProtocolFailure from error

        try:
            user = self._client.me(tokens.access_token)
        except AuthResponseError as error:
            if error.status == 401:
                raise InvalidCredentials from error
            if error.code == "account_inactive":
                raise AccountInactive from error
            raise ProviderUnavailable from error
        except (AuthUnavailableError, AuthProtocolError) as error:
            raise ProviderUnavailable from error

        if user.id != verified.subject or not user.is_active or user.email_verified_at is None:
            raise ProviderProtocolFailure

        session_id = self._sessions.create(
            verified.subject,
            user.first_name,
            user.last_name,
            tokens,
        )
        return LoginResult(
            session_id=session_id,
            user=SessionUser(
                id=user.id,
                first_name=user.first_name,
                last_name=user.last_name,
            ),
        )

    def resolve(self, session_id: str | None) -> SessionUser | None:
        return self._sessions.resolve(session_id)

    def logout(self, session_id: str | None) -> None:
        self._sessions.logout(session_id)

    def logout_all(self, session_id: str | None) -> bool:
        return self._sessions.logout_all(session_id)
