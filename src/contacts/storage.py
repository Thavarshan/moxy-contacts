"""Local SQLite and Cloudflare D1 storage for contacts and application sessions.

Every contact query is scoped by the authenticated owner UUID. Application
session rows hold only authenticated-encrypted provider tokens; plaintext token
material never reaches D1.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = ROOT / "migrations"


class ArchiveStoreError(RuntimeError):
    """Storage failed without including record contents in the error message."""


@dataclass(frozen=True, slots=True)
class ContactSummary:
    id: str
    owner_id: str
    display_name: str
    search_text: str
    duplicate_key: str
    original_sha256: str
    created_at: str
    updated_at: str
    original_size: int
    current_size: int


@dataclass(frozen=True, slots=True)
class ContactRecord(ContactSummary):
    original_vcard: bytes
    current_vcard: bytes


@dataclass(frozen=True, slots=True)
class AppSessionRecord:
    id: str
    user_id: str
    first_name: str
    last_name: str
    access_token_enc: str
    refresh_token_enc: str
    access_expires_at: int
    refresh_expires_at: int
    created_at: int
    last_seen_at: int
    absolute_expires_at: int
    refresh_lock_until: int


class ArchiveStore(Protocol):
    """Storage operations used by contact archive and authentication services."""

    def list_summaries(self, owner_id: str) -> list[ContactSummary]: ...

    def get_contact(self, owner_id: str, contact_id: str) -> ContactRecord | None: ...

    def all_contacts(self, owner_id: str) -> list[ContactRecord]: ...

    def contact_id_exists(self, contact_id: str) -> bool: ...

    def insert_contact(self, contact: ContactRecord) -> None: ...

    def update_contact(self, contact: ContactRecord) -> bool: ...

    def delete_contact(self, owner_id: str, contact_id: str) -> bool: ...

    def unowned_contact_count(self) -> int: ...

    def assign_unowned_contacts(self, owner_id: str) -> int: ...

    def create_session(self, session: AppSessionRecord) -> None: ...

    def get_session(self, session_id: str) -> AppSessionRecord | None: ...

    def update_session_tokens(
        self,
        session_id: str,
        *,
        access_token_enc: str,
        refresh_token_enc: str,
        access_expires_at: int,
        refresh_expires_at: int,
        last_seen_at: int,
        first_name: str,
        last_name: str,
    ) -> bool: ...

    def touch_session(self, session_id: str, last_seen_at: int) -> None: ...

    def delete_session(self, session_id: str) -> None: ...

    def delete_user_sessions(self, user_id: str) -> None: ...

    def try_acquire_refresh_lock(self, session_id: str, now: int, until: int) -> bool: ...

    def release_refresh_lock(self, session_id: str) -> None: ...


class SQLiteArchiveStore:
    """Straightforward, file-backed local storage for learning and offline tests."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            _apply_migrations(connection)

    def list_summaries(self, owner_id: str) -> list[ContactSummary]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM contacts WHERE owner_id = ? "
                "ORDER BY display_name COLLATE NOCASE, id",
                (owner_id,),
            ).fetchall()
        return [_summary_from_mapping(row) for row in rows]

    def get_contact(self, owner_id: str, contact_id: str) -> ContactRecord | None:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT contacts.*, contact_documents.version, contact_documents.vcard
                FROM contacts LEFT JOIN contact_documents
                  ON contacts.id = contact_documents.contact_id
                WHERE contacts.owner_id = ? AND contacts.id = ?
                ORDER BY contact_documents.version
                """,
                (owner_id, contact_id),
            ).fetchall()
        return _record_from_rows([dict(row) for row in rows])

    def all_contacts(self, owner_id: str) -> list[ContactRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT contacts.*, contact_documents.version, contact_documents.vcard
                FROM contacts JOIN contact_documents
                  ON contacts.id = contact_documents.contact_id
                WHERE contacts.owner_id = ?
                ORDER BY contacts.display_name COLLATE NOCASE, contacts.id
                """,
                (owner_id,),
            ).fetchall()
        return _records_from_rows([dict(row) for row in rows])

    def contact_id_exists(self, contact_id: str) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM contacts WHERE id = ? LIMIT 1", (contact_id,)
            ).fetchone()
        return row is not None

    def insert_contact(self, contact: ContactRecord) -> None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(_INSERT_CONTACT, _summary_values(contact))
            connection.executemany(
                "INSERT INTO contact_documents (contact_id, version, vcard) VALUES (?, ?, ?)",
                [
                    (contact.id, "original", contact.original_vcard.decode("utf-8")),
                    (contact.id, "current", contact.current_vcard.decode("utf-8")),
                ],
            )

    def update_contact(self, contact: ContactRecord) -> bool:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """
                UPDATE contacts SET display_name=?, search_text=?, duplicate_key=?,
                    updated_at=?, current_size=?
                WHERE id=? AND owner_id=?
                """,
                (
                    contact.display_name,
                    contact.search_text,
                    contact.duplicate_key,
                    contact.updated_at,
                    contact.current_size,
                    contact.id,
                    contact.owner_id,
                ),
            )
            if cursor.rowcount == 0:
                return False
            connection.execute(
                "UPDATE contact_documents SET vcard=? WHERE contact_id=? AND version='current'",
                (contact.current_vcard.decode("utf-8"), contact.id),
            )
        return True

    def delete_contact(self, owner_id: str, contact_id: str) -> bool:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                DELETE FROM contact_documents WHERE contact_id IN
                    (SELECT id FROM contacts WHERE id=? AND owner_id=?)
                """,
                (contact_id, owner_id),
            )
            cursor = connection.execute(
                "DELETE FROM contacts WHERE id=? AND owner_id=?",
                (contact_id, owner_id),
            )
        return cursor.rowcount > 0

    def unowned_contact_count(self) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM contacts WHERE owner_id IS NULL"
            ).fetchone()
        return int(row["count"]) if row is not None else 0

    def assign_unowned_contacts(self, owner_id: str) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE contacts SET owner_id=? WHERE owner_id IS NULL",
                (owner_id,),
            )
        return cursor.rowcount

    def create_session(self, session: AppSessionRecord) -> None:
        with self._connect() as connection:
            connection.execute(_INSERT_SESSION, _session_values(session))

    def get_session(self, session_id: str) -> AppSessionRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM app_sessions WHERE id=?", (session_id,)
            ).fetchone()
        return _session_from_mapping(row) if row is not None else None

    def update_session_tokens(
        self,
        session_id: str,
        *,
        access_token_enc: str,
        refresh_token_enc: str,
        access_expires_at: int,
        refresh_expires_at: int,
        last_seen_at: int,
        first_name: str,
        last_name: str,
    ) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE app_sessions SET access_token_enc=?, refresh_token_enc=?,
                    access_expires_at=?, refresh_expires_at=?, last_seen_at=?,
                    first_name=?, last_name=?, refresh_lock_until=0
                WHERE id=?
                """,
                (
                    access_token_enc,
                    refresh_token_enc,
                    access_expires_at,
                    refresh_expires_at,
                    last_seen_at,
                    first_name,
                    last_name,
                    session_id,
                ),
            )
        return cursor.rowcount > 0

    def touch_session(self, session_id: str, last_seen_at: int) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE app_sessions SET last_seen_at=? WHERE id=?",
                (last_seen_at, session_id),
            )

    def delete_session(self, session_id: str) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM app_sessions WHERE id=?", (session_id,))

    def delete_user_sessions(self, user_id: str) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM app_sessions WHERE user_id=?", (user_id,))

    def try_acquire_refresh_lock(self, session_id: str, now: int, until: int) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE app_sessions SET refresh_lock_until=?
                WHERE id=? AND refresh_lock_until <= ?
                """,
                (until, session_id, now),
            )
        return cursor.rowcount > 0

    def release_refresh_lock(self, session_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE app_sessions SET refresh_lock_until=0 WHERE id=?", (session_id,)
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection


class D1ArchiveStore:
    """Synchronous Flask adapter for Cloudflare's Workers D1 binding."""

    def __init__(self, database: Any) -> None:
        self._database = database

    def list_summaries(self, owner_id: str) -> list[ContactSummary]:
        rows = self._all(
            "SELECT * FROM contacts WHERE owner_id = ? ORDER BY display_name COLLATE NOCASE, id",
            (owner_id,),
        )
        return [_summary_from_mapping(row) for row in rows]

    def get_contact(self, owner_id: str, contact_id: str) -> ContactRecord | None:
        rows = self._all(
            """
            SELECT contacts.*, contact_documents.version, contact_documents.vcard
            FROM contacts LEFT JOIN contact_documents
              ON contacts.id = contact_documents.contact_id
            WHERE contacts.owner_id = ? AND contacts.id = ?
            ORDER BY contact_documents.version
            """,
            (owner_id, contact_id),
        )
        return _record_from_rows(rows)

    def all_contacts(self, owner_id: str) -> list[ContactRecord]:
        rows = self._all(
            """
            SELECT contacts.*, contact_documents.version, contact_documents.vcard
            FROM contacts JOIN contact_documents
              ON contacts.id = contact_documents.contact_id
            WHERE contacts.owner_id = ?
            ORDER BY contacts.display_name COLLATE NOCASE, contacts.id
            """,
            (owner_id,),
        )
        return _records_from_rows(rows)

    def contact_id_exists(self, contact_id: str) -> bool:
        rows = self._all("SELECT 1 AS present FROM contacts WHERE id = ? LIMIT 1", (contact_id,))
        return bool(rows)

    def insert_contact(self, contact: ContactRecord) -> None:
        statements = [
            self._statement(_INSERT_CONTACT, _summary_values(contact)),
            self._statement(
                "INSERT INTO contact_documents (contact_id, version, vcard) VALUES (?, ?, ?)",
                (contact.id, "original", contact.original_vcard.decode("utf-8")),
            ),
            self._statement(
                "INSERT INTO contact_documents (contact_id, version, vcard) VALUES (?, ?, ?)",
                (contact.id, "current", contact.current_vcard.decode("utf-8")),
            ),
        ]
        self._batch(statements)

    def update_contact(self, contact: ContactRecord) -> bool:
        statements = [
            self._statement(
                """
                UPDATE contacts SET display_name=?, search_text=?, duplicate_key=?,
                    updated_at=?, current_size=?
                WHERE id=? AND owner_id=?
                """,
                (
                    contact.display_name,
                    contact.search_text,
                    contact.duplicate_key,
                    contact.updated_at,
                    contact.current_size,
                    contact.id,
                    contact.owner_id,
                ),
            ),
            self._statement(
                "UPDATE contact_documents SET vcard=? WHERE contact_id=? AND version='current'",
                (contact.current_vcard.decode("utf-8"), contact.id),
            ),
        ]
        self._batch(statements)
        return self.get_contact(contact.owner_id, contact.id) is not None

    def delete_contact(self, owner_id: str, contact_id: str) -> bool:
        before = self._one(
            "SELECT id FROM contacts WHERE id=? AND owner_id=?", (contact_id, owner_id)
        )
        if before is None:
            return False
        self._batch(
            [
                self._statement(
                    """
                    DELETE FROM contact_documents WHERE contact_id IN
                        (SELECT id FROM contacts WHERE id=? AND owner_id=?)
                    """,
                    (contact_id, owner_id),
                ),
                self._statement(
                    "DELETE FROM contacts WHERE id=? AND owner_id=?",
                    (contact_id, owner_id),
                ),
            ]
        )
        return True

    def unowned_contact_count(self) -> int:
        row = self._one("SELECT COUNT(*) AS count FROM contacts WHERE owner_id IS NULL")
        return int(row["count"]) if row is not None else 0

    def assign_unowned_contacts(self, owner_id: str) -> int:
        return self._changes(
            self._statement("UPDATE contacts SET owner_id=? WHERE owner_id IS NULL", (owner_id,))
        )

    def create_session(self, session: AppSessionRecord) -> None:
        self._batch([self._statement(_INSERT_SESSION, _session_values(session))])

    def get_session(self, session_id: str) -> AppSessionRecord | None:
        row = self._one("SELECT * FROM app_sessions WHERE id=?", (session_id,))
        return _session_from_mapping(row) if row is not None else None

    def update_session_tokens(
        self,
        session_id: str,
        *,
        access_token_enc: str,
        refresh_token_enc: str,
        access_expires_at: int,
        refresh_expires_at: int,
        last_seen_at: int,
        first_name: str,
        last_name: str,
    ) -> bool:
        return bool(
            self._changes(
                self._statement(
                    """
                    UPDATE app_sessions SET access_token_enc=?, refresh_token_enc=?,
                        access_expires_at=?, refresh_expires_at=?, last_seen_at=?,
                        first_name=?, last_name=?, refresh_lock_until=0
                    WHERE id=?
                    """,
                    (
                        access_token_enc,
                        refresh_token_enc,
                        access_expires_at,
                        refresh_expires_at,
                        last_seen_at,
                        first_name,
                        last_name,
                        session_id,
                    ),
                )
            )
        )

    def touch_session(self, session_id: str, last_seen_at: int) -> None:
        self._batch(
            [
                self._statement(
                    "UPDATE app_sessions SET last_seen_at=? WHERE id=?",
                    (last_seen_at, session_id),
                )
            ]
        )

    def delete_session(self, session_id: str) -> None:
        self._batch([self._statement("DELETE FROM app_sessions WHERE id=?", (session_id,))])

    def delete_user_sessions(self, user_id: str) -> None:
        self._batch([self._statement("DELETE FROM app_sessions WHERE user_id=?", (user_id,))])

    def try_acquire_refresh_lock(self, session_id: str, now: int, until: int) -> bool:
        return bool(
            self._changes(
                self._statement(
                    """
                    UPDATE app_sessions SET refresh_lock_until=?
                    WHERE id=? AND refresh_lock_until <= ?
                    """,
                    (until, session_id, now),
                )
            )
        )

    def release_refresh_lock(self, session_id: str) -> None:
        self._batch(
            [
                self._statement(
                    "UPDATE app_sessions SET refresh_lock_until=0 WHERE id=?",
                    (session_id,),
                )
            ]
        )

    def _all(self, sql: str, parameters: Sequence[object] = ()) -> list[Mapping[str, Any]]:
        statement = self._statement(sql, parameters)
        result = _run_sync(statement.all())
        raw_rows = result["results"] if isinstance(result, Mapping) else result.results
        return [_mapping_from_js(row) for row in raw_rows]

    def _one(self, sql: str, parameters: Sequence[object] = ()) -> Mapping[str, Any] | None:
        rows = self._all(sql, parameters)
        return rows[0] if rows else None

    def _statement(self, sql: str, parameters: Sequence[object] = ()) -> Any:
        statement = self._database.prepare(sql)
        return statement.bind(*parameters) if parameters else statement

    def _batch(self, statements: list[Any]) -> Any:
        return _run_sync(self._database.batch(statements))

    def _changes(self, statement: Any) -> int:
        result = _run_sync(statement.run())
        try:
            meta = result["meta"] if isinstance(result, Mapping) else result.meta
            changes = meta["changes"] if isinstance(meta, Mapping) else meta.changes
            return int(changes)
        except (KeyError, TypeError, AttributeError) as error:
            raise ArchiveStoreError("Cloudflare D1 did not report an update count.") from error


def _apply_migrations(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            name TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """
    )
    applied = {
        str(row["name"])
        for row in connection.execute("SELECT name FROM schema_migrations").fetchall()
    }
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        name = path.name
        if name in applied:
            continue
        if name == "0001_initial.sql" and _table_exists(connection, "contacts"):
            connection.execute(
                "INSERT INTO schema_migrations (name, applied_at) VALUES (?, datetime('now'))",
                (name,),
            )
            continue
        connection.executescript(path.read_text(encoding="utf-8"))
        connection.execute(
            "INSERT INTO schema_migrations (name, applied_at) VALUES (?, datetime('now'))",
            (name,),
        )
        applied.add(name)


def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def _run_sync(awaitable: Any) -> Any:
    try:
        from pyodide.ffi import run_sync
    except ImportError as exc:
        raise RuntimeError("D1 storage is only available inside a Python Worker.") from exc
    return run_sync(awaitable)


def _mapping_from_js(value: object) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    try:
        import pyodide.ffi

        converter_name = "to_py"
        convert_to_python = getattr(pyodide.ffi, converter_name)
        converted = convert_to_python(value, dict_converter=dict)
    except (ImportError, TypeError, ValueError) as exc:
        raise ArchiveStoreError("Cloudflare D1 returned an unreadable query result.") from exc
    if not isinstance(converted, Mapping):
        raise ArchiveStoreError("Cloudflare D1 returned an unreadable query result.")
    return converted


def _summary_values(contact: ContactSummary) -> tuple[object, ...]:
    return (
        contact.id,
        contact.owner_id,
        contact.display_name,
        contact.search_text,
        contact.duplicate_key,
        contact.original_sha256,
        contact.created_at,
        contact.updated_at,
        contact.original_size,
        contact.current_size,
    )


_INSERT_CONTACT = """
INSERT INTO contacts (
    id, owner_id, display_name, search_text, duplicate_key, original_sha256,
    created_at, updated_at, original_size, current_size
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_SESSION = """
INSERT INTO app_sessions (
    id, user_id, first_name, last_name, access_token_enc, refresh_token_enc,
    access_expires_at, refresh_expires_at, created_at, last_seen_at,
    absolute_expires_at, refresh_lock_until
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _summary_from_mapping(row: Mapping[str, Any]) -> ContactSummary:
    return ContactSummary(
        id=str(row["id"]),
        owner_id=str(row["owner_id"]),
        display_name=str(row["display_name"]),
        search_text=str(row["search_text"]),
        duplicate_key=str(row["duplicate_key"]),
        original_sha256=str(row["original_sha256"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        original_size=int(row["original_size"]),
        current_size=int(row["current_size"]),
    )


def _record_from_rows(rows: Sequence[Mapping[str, Any]]) -> ContactRecord | None:
    if not rows:
        return None
    documents: dict[str, bytes] = {}
    for row in rows:
        version = row.get("version")
        value = row.get("vcard")
        if version and value is not None:
            documents[str(version)] = _as_utf8_bytes(value)
    if "original" not in documents or "current" not in documents:
        raise ArchiveStoreError("A contact record is missing a private vCard document.")
    return ContactRecord(
        **_summary_values_as_dict(_summary_from_mapping(rows[0])),
        original_vcard=documents["original"],
        current_vcard=documents["current"],
    )


def _records_from_rows(rows: Sequence[Mapping[str, Any]]) -> list[ContactRecord]:
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for row in rows:
        groups.setdefault(str(row["id"]), []).append(row)
    records = [_record_from_rows(group) for group in groups.values()]
    return [record for record in records if record is not None]


def _summary_values_as_dict(summary: ContactSummary) -> dict[str, Any]:
    return {
        "id": summary.id,
        "owner_id": summary.owner_id,
        "display_name": summary.display_name,
        "search_text": summary.search_text,
        "duplicate_key": summary.duplicate_key,
        "original_sha256": summary.original_sha256,
        "created_at": summary.created_at,
        "updated_at": summary.updated_at,
        "original_size": summary.original_size,
        "current_size": summary.current_size,
    }


def _session_values(session: AppSessionRecord) -> tuple[object, ...]:
    return (
        session.id,
        session.user_id,
        session.first_name,
        session.last_name,
        session.access_token_enc,
        session.refresh_token_enc,
        session.access_expires_at,
        session.refresh_expires_at,
        session.created_at,
        session.last_seen_at,
        session.absolute_expires_at,
        session.refresh_lock_until,
    )


def _session_from_mapping(row: Mapping[str, Any]) -> AppSessionRecord:
    return AppSessionRecord(
        id=str(row["id"]),
        user_id=str(row["user_id"]),
        first_name=str(row["first_name"]),
        last_name=str(row["last_name"]),
        access_token_enc=str(row["access_token_enc"]),
        refresh_token_enc=str(row["refresh_token_enc"]),
        access_expires_at=int(row["access_expires_at"]),
        refresh_expires_at=int(row["refresh_expires_at"]),
        created_at=int(row["created_at"]),
        last_seen_at=int(row["last_seen_at"]),
        absolute_expires_at=int(row["absolute_expires_at"]),
        refresh_lock_until=int(row["refresh_lock_until"]),
    )


def _as_utf8_bytes(value: object) -> bytes:
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8")
