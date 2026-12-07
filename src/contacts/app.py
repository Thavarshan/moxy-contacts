"""A small server-rendered Flask app for one private contacts archive."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import date
from functools import wraps
from io import BytesIO
from pathlib import Path
from typing import Any, cast

from flask import (
    Flask,
    abort,
    current_app,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException
from werkzeug.wrappers import Response

from contacts.archive import ArchiveError, ContactArchive, LegacyOwnershipError
from contacts.auth import (
    AccountInactive,
    AuthenticationError,
    AuthenticationService,
    EmailAlreadyRegistered,
    EmailNotVerified,
    InvalidCredentials,
    InvalidRegistration,
    InvalidVerificationToken,
    ProviderUnavailable,
)
from contacts.auth_client import AuthClient, default_transport
from contacts.contact_form import (
    ContactFormError,
    build_contact_vcard,
    contact_form_values_from_post,
    contact_form_values_from_vcard,
    empty_contact_form_values,
)
from contacts.jwt_verifier import JwksCache, JwtVerifier
from contacts.sessions import (
    SessionConfigurationError,
    SessionManager,
    SessionUser,
    load_token_cipher,
)
from contacts.storage import ArchiveStore, D1ArchiveStore, SQLiteArchiveStore
from contacts.vcards import PropertyView, parse_photo, parse_vcard

ROOT = Path(__file__).resolve().parents[2]
PUBLIC_DIR = ROOT / "public"
LOCAL_SECRET_KEY = "local-development-only-not-for-real-data"
MAX_UPLOAD_BYTES = 12 * 1024 * 1024
PUBLIC_ENDPOINTS = frozenset(
    {
        "health",
        "local_asset",
        "local_script",
        "login",
        "login_submit",
        "register",
        "register_submit",
        "verify_email",
    }
)
_HIDDEN_CONTACT_PROPERTIES = frozenset(
    {
        "VERSION",
        "PRODID",
        "REV",
        "UID",
        "N",
        "FN",
        "PHOTO",
        "LOGO",
        "SOUND",
        "KEY",
        "X-ABLABEL",
    }
)
_CONTACT_PROPERTY_LABELS = {
    "ADR": "Address",
    "BDAY": "Birthday",
    "EMAIL": "Email",
    "NICKNAME": "Nickname",
    "NOTE": "Notes",
    "ORG": "Organization",
    "TEL": "Phone",
    "TITLE": "Job title",
    "URL": "Website",
}


@dataclass(frozen=True, slots=True)
class _AuthRuntime:
    client: AuthClient
    verifier: JwtVerifier
    sessions: SessionManager
    service: AuthenticationService


def _avatar_initials(display_name: str) -> str:
    words = [
        "".join(character for character in word if character.isalnum())
        for word in display_name.split()
    ]
    words = [word for word in words if word]
    if not words:
        return "?"
    initials = words[0][0]
    initials += words[-1][0] if len(words) > 1 else words[0][1:2]
    return initials.upper()


def _contact_property_for_display(prop: PropertyView) -> dict[str, str]:
    name = _CONTACT_PROPERTY_LABELS.get(prop.name)
    if name is None:
        name = prop.name
    labels = [
        "Preferred" if value.strip().casefold() == "pref" else value.strip()
        for value in prop.label.split(",")
        if value.strip().casefold() not in {"internet", "voice"}
    ]
    return {"name": name, "label": ", ".join(labels), "value": prop.value}


def _editor_mode() -> str:
    return "fields" if request.form.get("editor_mode") == "fields" else "vcard"


def _binding_value(bindings: object, name: str) -> object | None:
    if isinstance(bindings, Mapping):
        return bindings.get(name)
    return getattr(bindings, name, None)


def _as_text(value: object | None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _config_float(name: str, default: float) -> float:
    try:
        return float(str(current_app.config.get(name, default)))
    except (TypeError, ValueError):
        return default


def _config_int(name: str, default: int) -> int:
    try:
        return int(str(current_app.config.get(name, default)))
    except (TypeError, ValueError):
        return default


def _load_worker_settings(app: Flask) -> None:
    """Make per-deployment settings available before Flask reads its session."""
    original_wsgi = app.wsgi_app
    binding_keys = (
        "APP_ENV",
        "SESSION_SECRET",
        "SESSION_ENCRYPTION_KEY",
        "AUTH_BASE_URL",
        "AUTH_ISSUER",
        "AUTH_AUDIENCE",
        "AUTH_JWKS_URL",
        "AUTH_CONNECT_TIMEOUT",
        "AUTH_READ_TIMEOUT",
        "SESSION_IDLE_TIMEOUT",
        "SESSION_ABSOLUTE_TIMEOUT",
        "LEGACY_OWNER_USER_ID",
    )

    def worker_settings_wsgi(environ: dict[str, Any], start_response: Callable[..., Any]) -> Any:
        bindings = environ.get("workers.env")
        if bindings is not None:
            for key in binding_keys:
                value = _binding_value(bindings, key)
                if value is not None:
                    app.config[key] = str(value)
            app_environment = str(app.config.get("APP_ENV", "development")).casefold()
            app.config["SESSION_COOKIE_SECURE"] = app_environment == "production"
            secret = _binding_value(bindings, "SESSION_SECRET")
            if app_environment == "production":
                app.secret_key = str(secret) if secret else None
            elif secret:
                app.secret_key = str(secret)
            elif not app.secret_key:
                app.secret_key = LOCAL_SECRET_KEY
        return original_wsgi(environ, start_response)

    app.wsgi_app = worker_settings_wsgi  # type: ignore[method-assign]


def create_app(
    config: dict[str, object] | None = None,
    *,
    store: ArchiveStore | None = None,
    local_database_path: str | Path | None = None,
) -> Flask:
    """Create the app; local runs use SQLite and deployed requests use the D1 binding."""
    app = Flask(__name__, static_folder=None, template_folder="templates")
    app.config.from_mapping(
        APP_ENV="development",
        SECRET_KEY=None,
        SESSION_COOKIE_NAME="moxy_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,
        SESSION_COOKIE_PATH="/",
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=12 * 60 * 60,
        MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
        ARCHIVE_STORE=store,
        LOCAL_DATABASE_PATH=str(local_database_path or ROOT / "instance" / "contacts.sqlite3"),
        AUTH_BASE_URL="https://auth.thavarshan.com",
        AUTH_ISSUER="https://auth.thavarshan.com",
        AUTH_AUDIENCE="auth.thavarshan.com",
        AUTH_JWKS_URL="https://auth.thavarshan.com/.well-known/jwks.json",
        AUTH_CONNECT_TIMEOUT=5.0,
        AUTH_READ_TIMEOUT=10.0,
        SESSION_ENCRYPTION_KEY=None,
        SESSION_IDLE_TIMEOUT=3600,
        SESSION_ABSOLUTE_TIMEOUT=43200,
        LEGACY_OWNER_USER_ID=None,
        AUTH_CLIENT=None,
        JWT_VERIFIER=None,
        AUTH_TRANSPORT=None,
        JWT_CACHE_TTL=300.0,
    )
    if config:
        app.config.update(config)
    if app.config.get("SECRET_KEY"):
        app.secret_key = str(app.config["SECRET_KEY"])
    elif str(app.config["APP_ENV"]).casefold() == "development":
        app.secret_key = LOCAL_SECRET_KEY
    app.config["SESSION_COOKIE_SECURE"] = str(app.config["APP_ENV"]).casefold() == "production"
    _load_worker_settings(app)

    def app_env() -> str:
        return str(current_app.config.get("APP_ENV", "development")).casefold()

    def current_archive() -> ContactArchive:
        return ContactArchive(store_from_config())

    def store_from_config() -> ArchiveStore:
        existing = current_app.config.get("ARCHIVE_STORE")
        if existing is not None:
            return cast(ArchiveStore, existing)
        bindings = request.environ.get("workers.env")
        database = _binding_value(bindings, "DB") if bindings is not None else None
        if database is not None:
            return D1ArchiveStore(database)
        if app_env() == "production":
            abort(503)
        local_store = SQLiteArchiveStore(current_app.config["LOCAL_DATABASE_PATH"])
        current_app.config["ARCHIVE_STORE"] = local_store
        return local_store

    def database_available() -> bool:
        if current_app.config.get("ARCHIVE_STORE") is not None:
            return True
        bindings = request.environ.get("workers.env")
        return _binding_value(bindings, "DB") is not None

    def configuration_ready() -> bool:
        if app_env() != "production":
            return True
        if not current_app.secret_key or not database_available():
            return False
        required = (
            "SESSION_ENCRYPTION_KEY",
            "AUTH_BASE_URL",
            "AUTH_ISSUER",
            "AUTH_AUDIENCE",
            "AUTH_JWKS_URL",
        )
        return all(str(current_app.config.get(key) or "").strip() for key in required)

    def auth_runtime() -> _AuthRuntime:
        config_map = current_app.config
        store = store_from_config()
        client = config_map.get("AUTH_CLIENT")
        if client is None:
            client = AuthClient(
                str(config_map["AUTH_BASE_URL"]),
                str(config_map["AUTH_JWKS_URL"]),
                connect_timeout=_config_float("AUTH_CONNECT_TIMEOUT", 5.0),
                read_timeout=_config_float("AUTH_READ_TIMEOUT", 10.0),
                transport=config_map.get("AUTH_TRANSPORT") or default_transport(),
            )
        verifier = config_map.get("JWT_VERIFIER")
        if verifier is None:
            verifier_key = (
                str(config_map["AUTH_ISSUER"]),
                str(config_map["AUTH_AUDIENCE"]),
                str(config_map["AUTH_JWKS_URL"]),
            )
            verifier_cache: dict[tuple[str, str, str], JwtVerifier] = (
                current_app.extensions.setdefault("moxy_jwt_verifiers", {})
            )
            verifier = verifier_cache.get(verifier_key)
            if verifier is None:
                verifier = JwtVerifier(
                    str(config_map["AUTH_ISSUER"]),
                    str(config_map["AUTH_AUDIENCE"]),
                    JwksCache(
                        client.fetch_jwks,
                        ttl_seconds=_config_float("JWT_CACHE_TTL", 300.0),
                    ),
                )
                verifier_cache[verifier_key] = verifier
        cipher = load_token_cipher(
            _as_text(config_map.get("SESSION_ENCRYPTION_KEY")),
            app_env=app_env(),
            session_secret=str(current_app.secret_key) if current_app.secret_key else None,
        )
        sessions = SessionManager(
            store,
            cipher,
            client,
            verifier,
            idle_timeout_seconds=_config_int("SESSION_IDLE_TIMEOUT", 3600),
            absolute_timeout_seconds=_config_int("SESSION_ABSOLUTE_TIMEOUT", 43200),
        )
        return _AuthRuntime(
            client=client,
            verifier=verifier,
            sessions=sessions,
            service=AuthenticationService(client, verifier, sessions),
        )

    def current_user() -> SessionUser | None:
        return getattr(g, "current_user", None)

    def require_authenticated_user() -> SessionUser:
        user = current_user()
        if user is None:
            abort(401)
        return user

    def safe_next(value: str | None) -> str | None:
        if not value or not value.startswith("/") or value.startswith("//"):
            return None
        if "\\" in value or any(ord(character) < 32 for character in value):
            return None
        return value

    def login_redirect() -> Response:
        target = request.full_path if request.method in {"GET", "HEAD"} else None
        if target and target.endswith("?"):
            target = target[:-1]
        return redirect(url_for("login", next=safe_next(target)))

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if current_user() is None:
                return login_redirect()
            return view(*args, **kwargs)

        return wrapper

    def render_auth_error(template: str, title: str, message: str, status: int) -> tuple[str, int]:
        return (
            render_template(
                template,
                title=title,
                error=message,
                status=status,
            ),
            status,
        )

    @app.before_request
    def prepare_request() -> Response | tuple[str, int] | None:
        if request.routing_exception is not None:
            return None
        if request.endpoint in {"local_asset", "local_script"}:
            return None
        if request.endpoint == "health":
            return None
        if not configuration_ready():
            return (
                render_template(
                    "error.html",
                    title="Private archive is not ready",
                    message="The private archive is not configured yet.",
                    status=503,
                ),
                503,
            )
        try:
            runtime = auth_runtime()
        except SessionConfigurationError:
            return (
                render_template(
                    "error.html",
                    title="Private archive is not ready",
                    message="The private archive is not configured yet.",
                    status=503,
                ),
                503,
            )

        if not current_app.extensions.get("moxy_legacy_ownership_ready"):
            try:
                current_archive().ensure_legacy_ownership(
                    _as_text(current_app.config.get("LEGACY_OWNER_USER_ID"))
                )
            except LegacyOwnershipError:
                return (
                    render_template(
                        "error.html",
                        title="Private archive is not ready",
                        message="Existing contacts still need an explicit owner.",
                        status=503,
                    ),
                    503,
                )
            current_app.extensions["moxy_legacy_ownership_ready"] = True

        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            supplied = request.form.get("csrf_token", "")
            expected = session.get("csrf_token", "")
            if not supplied or not expected or not secrets.compare_digest(supplied, expected):
                return (
                    render_template(
                        "error.html",
                        title="Request could not be verified",
                        message="Reload the page and submit the form again.",
                        status=400,
                    ),
                    400,
                )
        if not session.get("csrf_token"):
            session["csrf_token"] = secrets.token_urlsafe(32)
        g.csrf_token = session["csrf_token"]

        session_id = session.get("app_session_id")
        user = runtime.service.resolve(str(session_id)) if session_id else None
        if session_id and user is None:
            session.pop("app_session_id", None)
        g.current_user = user

        if request.endpoint not in PUBLIC_ENDPOINTS and user is None:
            return login_redirect()
        return None

    @app.context_processor
    def add_template_helpers() -> dict[str, object]:
        return {
            "csrf_token": str(getattr(g, "csrf_token", "")),
            "current_user": current_user(),
        }

    @app.after_request
    def set_response_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; img-src 'self'; base-uri 'self'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        if request.endpoint in {"local_asset", "local_script"}:
            response.headers["Cache-Control"] = "public, max-age=3600"
        else:
            response.headers["Cache-Control"] = "private, no-store"
        if app_env() == "production":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.errorhandler(HTTPException)
    def safe_http_error(error: HTTPException) -> tuple[str, int]:
        status = error.code or 500
        messages = {
            404: ("Page not found", "That page or contact is not in the archive."),
            405: ("Method not supported", "That action is not available."),
            413: ("Upload too large", "The upload must be 12 MB or smaller."),
            401: ("Sign in required", "Sign in to continue."),
        }
        title, message = messages.get(
            status, ("Request could not be completed", "Check the address and try again.")
        )
        return render_template("error.html", title=title, message=message, status=status), status

    @app.errorhandler(Exception)
    def safe_unexpected_error(error: Exception) -> tuple[str, int]:
        request_id = secrets.token_hex(4)
        logging.getLogger("contacts").error(
            "Request failed id=%s method=%s route=%s type=%s",
            request_id,
            request.method,
            request.url_rule.rule if request.url_rule else "unmatched",
            type(error).__name__,
        )
        return (
            render_template(
                "error.html",
                title="Something went wrong",
                message=f"The request failed. Reference: {request_id}.",
                status=500,
            ),
            500,
        )

    @app.get("/login")
    def login() -> str | Response:
        if current_user() is not None:
            return redirect(url_for("home"))
        return render_template(
            "login.html",
            title="Sign in",
            next_value=safe_next(request.args.get("next")) or "",
            verified=request.args.get("verified") == "1",
            logged_out=request.args.get("logged_out", ""),
        )

    @app.post("/login")
    def login_submit() -> str | Response | tuple[str, int]:
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        next_value = safe_next(request.form.get("next")) or ""
        if not email or not password:
            return render_auth_error(
                "login.html", "Sign in", "Enter your email address and password.", 400
            )
        runtime = auth_runtime()
        try:
            result = runtime.service.login(email, password)
        except InvalidCredentials:
            return render_auth_error(
                "login.html", "Sign in", "The email or password is incorrect.", 200
            )
        except EmailNotVerified:
            return render_auth_error(
                "login.html",
                "Sign in",
                "Verify your email address before signing in. Check your inbox for the link.",
                200,
            )
        except AccountInactive:
            return render_auth_error("login.html", "Sign in", "This account is inactive.", 200)
        except ProviderUnavailable:
            return render_auth_error(
                "login.html",
                "Sign in",
                "Authentication is temporarily unavailable. Try again in a moment.",
                503,
            )
        except AuthenticationError:
            return render_auth_error(
                "login.html", "Sign in", "Sign-in could not be completed safely.", 200
            )

        next_target = next_value or url_for("home")
        session.clear()
        session["app_session_id"] = result.session_id
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True
        return redirect(next_target)

    @app.get("/register")
    def register() -> str:
        return render_template(
            "register.html", title="Create an account", values=_empty_registration_values()
        )

    @app.post("/register")
    def register_submit() -> str | tuple[str, int]:
        values = _registration_values_from_form()
        error = _registration_validation_error(values)
        if error:
            return render_template(
                "register.html", title="Create an account", values=values, error=error
            ), 400
        runtime = auth_runtime()
        try:
            runtime.service.register(
                first_name=str(values["first_name"]),
                last_name=str(values["last_name"]),
                email=str(values["email"]),
                phone=str(values["phone"]),
                password=request.form.get("password", ""),
                date_of_birth=str(values["date_of_birth"]) or None,
            )
        except EmailAlreadyRegistered:
            return render_template(
                "register.html",
                title="Create an account",
                values=values,
                error=EmailAlreadyRegistered.message,
            ), 409
        except InvalidRegistration as error_result:
            field_messages = "; ".join(
                item["message"] for item in error_result.fields if item.get("message")
            )
            return render_template(
                "register.html",
                title="Create an account",
                values=values,
                error=field_messages or "Check the registration details and try again.",
            ), 400
        except ProviderUnavailable:
            return render_template(
                "register.html",
                title="Create an account",
                values=values,
                error=ProviderUnavailable.message,
            ), 503
        except AuthenticationError:
            return render_template(
                "register.html",
                title="Create an account",
                values=values,
                error="Registration could not be completed safely.",
            ), 400
        return render_template(
            "register_success.html", title="Check your email", email=str(values["email"])
        )

    @app.route("/verify-email", methods=["GET", "POST"])
    def verify_email() -> str | Response | tuple[str, int]:
        if request.method == "POST":
            token = request.form.get("token", "").strip()
        else:
            token = request.args.get("token", "").strip()
        if not token:
            return render_template(
                "verify_email.html",
                title="Verify your email",
                token="",
                error="Open the verification link from your email to continue.",
            ), 400
        if len(token) < 16 or len(token) > 512:
            return render_template(
                "verify_email.html",
                title="Verify your email",
                token="",
                error="This verification link is invalid or incomplete.",
            ), 400
        if request.method == "GET":
            return render_template("verify_email.html", title="Verify your email", token=token)
        try:
            auth_runtime().service.verify_email(token)
        except InvalidVerificationToken:
            return render_template(
                "verify_email.html",
                title="Verify your email",
                token="",
                error=InvalidVerificationToken.message,
            ), 400
        except ProviderUnavailable:
            return render_template(
                "verify_email.html",
                title="Verify your email",
                token="",
                error=ProviderUnavailable.message,
            ), 503
        return redirect(url_for("login", verified="1"))

    @app.post("/logout")
    def logout() -> Response:
        session_id = session.get("app_session_id")
        auth_runtime().service.logout(str(session_id) if session_id else None)
        session.clear()
        return redirect(url_for("login"))

    @app.post("/logout-all")
    def logout_all() -> Response:
        session_id = session.get("app_session_id")
        auth_runtime().service.logout_all(str(session_id) if session_id else None)
        session.clear()
        return redirect(url_for("login", logged_out="all"))

    @app.get("/")
    @login_required
    def home() -> str:
        return render_template("home.html")

    @app.get("/healthz")
    def health() -> Response:
        return jsonify(status="ok")

    @app.get("/css/<path:filename>")
    def local_asset(filename: str) -> Response:
        return send_from_directory(PUBLIC_DIR / "css", filename)

    @app.get("/js/<path:filename>")
    def local_script(filename: str) -> Response:
        return send_from_directory(PUBLIC_DIR / "js", filename)

    @app.get("/contacts")
    @login_required
    def browse() -> str:
        owner = require_authenticated_user().id
        return render_template("browse.html", contacts=current_archive().list_contacts(owner))

    @app.get("/search")
    @login_required
    def search() -> str:
        owner = require_authenticated_user().id
        query = request.args.get("q", "")[:200]
        contacts = current_archive().search_contacts(owner, query)
        return render_template("browse.html", contacts=contacts, query=query, searched=True)

    @app.route("/contacts/import", methods=["GET", "POST"])
    @login_required
    def import_contacts() -> tuple[str, int] | str:
        if request.method == "GET":
            return render_template("import.html")
        owner = require_authenticated_user().id
        upload = request.files.get("file")
        if upload is None or not upload.filename or not upload.filename.casefold().endswith(".vcf"):
            return render_template(
                "import.html", error="Choose a .vcf file exported from your iPhone."
            ), 400
        report = current_archive().import_vcards(
            owner,
            upload.read(),
            include_exact_duplicates=request.form.get("include_exact_duplicates") == "yes",
        )
        status = (
            400
            if report.imported_count == 0 and report.issues and not report.exact_duplicates
            else 200
        )
        return render_template("import_result.html", report=report), status

    @app.route("/contacts/new", methods=["GET", "POST"])
    @login_required
    def new_contact() -> str | Response | tuple[str, int]:
        starter = (
            "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Example;New;;;\r\nFN:New Example\r\nEND:VCARD\r\n"
        )
        if request.method == "GET":
            return render_template(
                "edit.html",
                title="Add a contact",
                vcard=starter,
                editor_mode="fields",
                form_values=empty_contact_form_values(),
            )
        owner = require_authenticated_user().id
        editor_mode = _editor_mode()
        try:
            payload = (
                build_contact_vcard(request.form)
                if editor_mode == "fields"
                else request.form.get("vcard", "").encode("utf-8")
            )
            contact = current_archive().create_contact(owner, payload)
        except (ArchiveError, ContactFormError) as error:
            return render_template(
                "edit.html",
                title="Add a contact",
                vcard=request.form.get("vcard", ""),
                editor_mode=editor_mode,
                form_values=(
                    contact_form_values_from_post(request.form)
                    if editor_mode == "fields"
                    else empty_contact_form_values()
                ),
                error=str(error),
            ), 400
        return redirect(url_for("contact_detail", contact_id=contact.id))

    @app.get("/contacts/<contact_id>")
    @login_required
    def contact_detail(contact_id: str) -> str:
        owner = require_authenticated_user().id
        contact = current_archive().get_contact(owner, contact_id)
        if contact is None:
            abort(404)
        card = parse_vcard(contact.current_vcard)
        return render_template(
            "contact.html",
            contact=contact,
            avatar_initials=_avatar_initials(contact.display_name),
            properties=[
                _contact_property_for_display(prop)
                for prop in card.properties
                if prop.name not in _HIDDEN_CONTACT_PROPERTIES
            ],
            technical_properties=[
                _contact_property_for_display(prop)
                for prop in card.properties
                if prop.name in _HIDDEN_CONTACT_PROPERTIES
            ],
        )

    @app.route("/contacts/<contact_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_contact(contact_id: str) -> str | Response | tuple[str, int]:
        owner = require_authenticated_user().id
        contact = current_archive().get_contact(owner, contact_id)
        if contact is None:
            abort(404)
        if request.method == "GET":
            return render_template(
                "edit.html",
                title="Edit contact",
                contact=contact,
                vcard=contact.current_vcard.decode("utf-8"),
                editor_mode="fields",
                form_values=contact_form_values_from_vcard(contact.current_vcard),
            )
        editor_mode = _editor_mode()
        text = request.form.get("vcard", "")
        try:
            payload = (
                build_contact_vcard(request.form, existing_vcard=contact.current_vcard)
                if editor_mode == "fields"
                else text.encode("utf-8")
            )
            current_archive().update_contact(owner, contact_id, payload)
        except (ArchiveError, ContactFormError) as error:
            return render_template(
                "edit.html",
                title="Edit contact",
                contact=contact,
                vcard=text,
                editor_mode=editor_mode,
                form_values=(
                    contact_form_values_from_post(request.form)
                    if editor_mode == "fields"
                    else contact_form_values_from_vcard(contact.current_vcard)
                ),
                error=str(error),
            ), 400
        return redirect(url_for("contact_detail", contact_id=contact_id))

    @app.get("/contacts/<contact_id>/export.vcf")
    @login_required
    def export_contact(contact_id: str) -> Response:
        owner = require_authenticated_user().id
        contact = current_archive().get_contact(owner, contact_id)
        if contact is None:
            abort(404)
        payload = contact.current_vcard
        return send_file(
            BytesIO(payload),
            mimetype="text/vcard; charset=utf-8",
            as_attachment=True,
            download_name=f"contact-{contact_id}.vcf",
            max_age=0,
            etag=False,
        )

    @app.get("/contacts/<contact_id>/original.vcf")
    @login_required
    def download_original(contact_id: str) -> Response:
        owner = require_authenticated_user().id
        contact = current_archive().get_contact(owner, contact_id)
        if contact is None:
            abort(404)
        return send_file(
            BytesIO(contact.original_vcard),
            mimetype="text/vcard; charset=utf-8",
            as_attachment=True,
            download_name=f"contact-{contact_id}-original.vcf",
            max_age=0,
            etag=False,
        )

    @app.get("/contacts/<contact_id>/photo")
    @login_required
    def contact_photo(contact_id: str) -> Response:
        owner = require_authenticated_user().id
        contact = current_archive().get_contact(owner, contact_id)
        if contact is None:
            abort(404)
        image = parse_photo(contact.current_vcard)
        if image is None:
            abort(404)
        photo, media_type = image
        response = make_response(photo)
        response.headers["Content-Type"] = media_type
        response.headers["Content-Disposition"] = "inline"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.route("/contacts/<contact_id>/delete", methods=["GET", "POST"])
    @login_required
    def delete_contact(contact_id: str) -> str | Response | tuple[str, int]:
        owner = require_authenticated_user().id
        contact = current_archive().get_contact(owner, contact_id)
        if contact is None:
            abort(404)
        if request.method == "GET":
            return render_template("delete.html", contact=contact)
        if request.form.get("confirm") != "yes":
            return render_template(
                "delete.html", contact=contact, error="Confirm the deletion to continue."
            ), 400
        current_archive().delete_contact(owner, contact_id)
        return redirect(url_for("browse"))

    @app.get("/archive/backup.zip")
    @login_required
    def download_backup() -> Response:
        owner = require_authenticated_user().id
        payload = current_archive().create_backup(owner)
        return send_file(
            BytesIO(payload),
            mimetype="application/zip",
            as_attachment=True,
            download_name="moxy-contacts-backup.zip",
            max_age=0,
            etag=False,
        )

    @app.route("/archive/restore", methods=["GET", "POST"])
    @login_required
    def restore_backup() -> str | tuple[str, int]:
        if request.method == "GET":
            return render_template("restore.html")
        owner = require_authenticated_user().id
        upload = request.files.get("file")
        if upload is None or not upload.filename or not upload.filename.casefold().endswith(".zip"):
            return render_template("restore.html", error="Choose a Moxy backup .zip file."), 400
        try:
            report = current_archive().restore_backup(
                owner,
                upload.read(),
                include_exact_duplicates=request.form.get("include_exact_duplicates") == "yes",
            )
        except ArchiveError as error:
            return render_template("restore.html", error=str(error)), 400
        return render_template("restore_result.html", report=report)

    return app


def _empty_registration_values() -> dict[str, str]:
    return {
        "first_name": "",
        "last_name": "",
        "email": "",
        "phone": "",
        "date_of_birth": "",
    }


def _registration_values_from_form() -> dict[str, str]:
    return {
        "first_name": request.form.get("first_name", "").strip(),
        "last_name": request.form.get("last_name", "").strip(),
        "email": request.form.get("email", "").strip(),
        "phone": request.form.get("phone", "").strip(),
        "date_of_birth": request.form.get("date_of_birth", "").strip(),
    }


def _registration_validation_error(values: dict[str, str]) -> str | None:
    for key, label in (("first_name", "First name"), ("last_name", "Last name")):
        value = values[key]
        if not value:
            return f"Enter your {label.lower()}."
        if len(value) > 100:
            return f"{label} must be 100 characters or fewer."
        if any(ord(character) < 32 for character in value):
            return f"{label} contains invalid characters."
    email = values["email"]
    if not email or "@" not in email or len(email) > 254:
        return "Enter a valid email address."
    if not values["phone"]:
        return "Enter your phone number in international format."
    password = request.form.get("password", "")
    confirmation = request.form.get("password_confirmation", "")
    if len(password) < 12 or len(password) > 128:
        return "Password must be between 12 and 128 characters."
    if password != confirmation:
        return "The password confirmation does not match."
    if values["date_of_birth"]:
        try:
            born = date.fromisoformat(values["date_of_birth"])
        except ValueError:
            return "Enter a valid date of birth or leave it blank."
        if born > date.today() or born.year < 1900:
            return "Enter a plausible date of birth or leave it blank."
    return None
