"""Archive behavior tests use only synthetic vCards and a temporary SQLite database."""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

from contacts.archive import ArchiveError, ContactArchive, LegacyOwnershipError
from contacts.storage import SQLiteArchiveStore
from contacts.vcards import parse_vcard
from tests.conftest import OTHER_OWNER, OWNER

FIXTURE = Path(__file__).parent / "fixtures" / "iphone_style.vcf"
SOURCE_CARD = FIXTURE.read_bytes()


@pytest.fixture
def store(tmp_path: Path) -> SQLiteArchiveStore:
    return SQLiteArchiveStore(tmp_path / "archive.sqlite3")


def test_import_persists_and_can_be_read_from_a_new_store_instance(
    store: SQLiteArchiveStore,
) -> None:
    report = ContactArchive(store).import_vcards(OWNER, SOURCE_CARD)
    reopened = ContactArchive(SQLiteArchiveStore(store.path))

    assert report.imported_count == 1
    assert reopened.get_contact(OWNER, report.contact_ids[0]).original_vcard == SOURCE_CARD
    assert reopened.get_contact(OWNER, report.contact_ids[0]).current_vcard == SOURCE_CARD


def test_exact_duplicate_is_reported_and_skipped_unless_user_opts_in(
    store: SQLiteArchiveStore,
) -> None:
    archive = ContactArchive(store)
    first = archive.import_vcards(OWNER, SOURCE_CARD)
    skipped = archive.import_vcards(OWNER, SOURCE_CARD)
    repeated = archive.import_vcards(OWNER, SOURCE_CARD, include_exact_duplicates=True)

    assert first.imported_count == repeated.imported_count == 1
    assert skipped.imported_count == 0
    assert skipped.exact_duplicates == 1
    assert len(archive.list_contacts(OWNER)) == 2
    assert first.contact_ids[0] != repeated.contact_ids[0]


def test_possible_duplicate_is_kept_as_a_separate_contact_with_a_warning(
    store: SQLiteArchiveStore,
) -> None:
    archive = ContactArchive(store)
    archive.import_vcards(OWNER, SOURCE_CARD)
    slightly_changed = SOURCE_CARD.replace(b"Met at a synthetic", b"Met at another synthetic")

    report = archive.import_vcards(OWNER, slightly_changed)

    assert report.imported_count == 1
    assert report.possible_duplicates == 1
    assert len(archive.list_contacts(OWNER)) == 2


def test_edit_changes_export_but_keeps_exact_original_for_backup(
    store: SQLiteArchiveStore,
) -> None:
    archive = ContactArchive(store)
    contact_id = archive.import_vcards(OWNER, SOURCE_CARD).contact_ids[0]
    edited = SOURCE_CARD.replace(b"Dr. Zo\xc3\xab S. Koda", b"Professor Zo\xc3\xab S. Koda")
    edited = edited.replace(b"zoe.work@example.test", b"zoe.new@example.test")

    contact = archive.update_contact(OWNER, contact_id, edited)

    assert contact.original_vcard == SOURCE_CARD
    assert contact.current_vcard == edited
    assert (
        parse_vcard(archive.export_contact(OWNER, contact_id)).display_name
        == "Professor Zoë S. Koda"
    )


def test_search_matches_unicode_and_repeated_contact_properties(store: SQLiteArchiveStore) -> None:
    archive = ContactArchive(store)
    archive.import_vcards(OWNER, SOURCE_CARD)

    assert [c.display_name for c in archive.search_contacts(OWNER, "ZOË")] == ["Dr. Zoë S. Koda"]
    assert [c.display_name for c in archive.search_contacts(OWNER, "zoe.work@example.test")]
    assert [c.display_name for c in archive.search_contacts(OWNER, "Colombo")]
    assert archive.search_contacts(OWNER, "not present") == []


def test_create_contact_validates_one_card_and_assigns_a_new_id(store: SQLiteArchiveStore) -> None:
    archive = ContactArchive(store)

    contact = archive.create_contact(OWNER, SOURCE_CARD)

    assert contact.id
    assert contact.original_vcard == SOURCE_CARD
    assert len(archive.list_contacts(OWNER)) == 1
    with pytest.raises(ArchiveError, match="one contact"):
        archive.create_contact(OWNER, SOURCE_CARD + SOURCE_CARD)


def test_large_vcard_metadata_is_bounded_before_storage(store: SQLiteArchiveStore) -> None:
    archive = ContactArchive(store)
    long_name = "Zoë " * 30_000
    payload = (
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:"
        + long_name
        + "\r\nTEL;TYPE=CELL:+1-555-0100\r\nEND:VCARD\r\n"
    ).encode("utf-8")

    contact = archive.create_contact(OWNER, payload)

    assert contact.original_vcard == payload
    assert len(contact.display_name.encode("utf-8")) <= 4096
    assert len(contact.search_text.encode("utf-8")) <= 128 * 1024
    assert len(contact.duplicate_key) == 64


def test_backup_contains_original_current_and_sha256_manifest(store: SQLiteArchiveStore) -> None:
    archive = ContactArchive(store)
    contact_id = archive.import_vcards(OWNER, SOURCE_CARD).contact_ids[0]
    edited = SOURCE_CARD.replace(b"Keep this unknown value", b"Keep this edited value")
    archive.update_contact(OWNER, contact_id, edited)

    backup = archive.create_backup(OWNER)

    with zipfile.ZipFile(io.BytesIO(backup)) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        row = manifest["contacts"][0]
        original = bundle.read(row["original_path"])
        current = bundle.read(row["current_path"])
    assert original == SOURCE_CARD
    assert current == edited
    assert row["original_sha256"] == hashlib.sha256(original).hexdigest()
    assert row["current_sha256"] == hashlib.sha256(current).hexdigest()


def test_restore_recovers_both_versions_and_never_overwrites_existing_data(
    store: SQLiteArchiveStore, tmp_path: Path
) -> None:
    source = ContactArchive(store)
    original_id = source.import_vcards(OWNER, SOURCE_CARD).contact_ids[0]
    edited = SOURCE_CARD.replace(b"Keep this unknown value", b"Current edited value")
    source.update_contact(OWNER, original_id, edited)
    backup = source.create_backup(OWNER)

    target = ContactArchive(SQLiteArchiveStore(tmp_path / "recovered.sqlite3"))
    restored = target.restore_backup(OWNER, backup)
    repeated = target.restore_backup(OWNER, backup)

    assert restored.imported_count == 1
    assert repeated.imported_count == 0
    assert repeated.exact_duplicates == 1
    recovered = target.get_contact(OWNER, original_id)
    assert recovered.original_vcard == SOURCE_CARD
    assert recovered.current_vcard == edited


def test_restore_checks_all_hashes_before_writing_any_contact(
    store: SQLiteArchiveStore, tmp_path: Path
) -> None:
    archive = ContactArchive(store)
    archive.import_vcards(OWNER, SOURCE_CARD)
    backup = archive.create_backup(OWNER)
    with zipfile.ZipFile(io.BytesIO(backup)) as bundle:
        members = {name: bundle.read(name) for name in bundle.namelist()}
    manifest = json.loads(members["manifest.json"])
    row = manifest["contacts"][0]
    members[row["current_path"]] = SOURCE_CARD.replace("Zoë".encode(), b"Other")
    changed = io.BytesIO()
    with zipfile.ZipFile(changed, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, data in members.items():
            bundle.writestr(name, data)

    empty = ContactArchive(SQLiteArchiveStore(tmp_path / "empty.sqlite3"))
    with pytest.raises(ArchiveError, match="checksum"):
        empty.restore_backup(OWNER, changed.getvalue())
    assert empty.list_contacts(OWNER) == []


def test_delete_removes_contact_and_both_vcard_versions(store: SQLiteArchiveStore) -> None:
    archive = ContactArchive(store)
    contact_id = archive.import_vcards(OWNER, SOURCE_CARD).contact_ids[0]

    assert archive.delete_contact(OWNER, contact_id) is True
    assert archive.get_contact(OWNER, contact_id) is None
    assert archive.delete_contact(OWNER, contact_id) is False


def test_contacts_are_isolated_between_owners(store: SQLiteArchiveStore) -> None:
    archive = ContactArchive(store)
    mine = archive.import_vcards(OWNER, SOURCE_CARD).contact_ids[0]
    theirs = archive.import_vcards(OTHER_OWNER, SOURCE_CARD).contact_ids[0]

    assert archive.get_contact(OWNER, mine) is not None
    assert archive.get_contact(OWNER, theirs) is None
    assert archive.get_contact(OTHER_OWNER, mine) is None
    assert [item.id for item in archive.list_contacts(OWNER)] == [mine]
    assert [item.id for item in archive.list_contacts(OTHER_OWNER)] == [theirs]
    with pytest.raises(ArchiveError):
        archive.export_contact(OTHER_OWNER, mine)
    assert archive.delete_contact(OTHER_OWNER, mine) is False
    assert archive.get_contact(OWNER, mine) is not None


def test_owner_scope_applies_to_exports_backups_and_duplicate_detection(
    store: SQLiteArchiveStore, tmp_path: Path
) -> None:
    archive = ContactArchive(store)
    archive.import_vcards(OTHER_OWNER, SOURCE_CARD)

    report = archive.import_vcards(OWNER, SOURCE_CARD)
    assert report.imported_count == 1
    assert report.exact_duplicates == 0
    backup = archive.create_backup(OWNER)
    with zipfile.ZipFile(io.BytesIO(backup)) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        assert len(manifest["contacts"]) == 1

    target = ContactArchive(SQLiteArchiveStore(tmp_path / "target.sqlite3"))
    target.import_vcards(OTHER_OWNER, SOURCE_CARD)
    restored = target.restore_backup(OWNER, backup)
    assert restored.imported_count == 1
    assert len(target.list_contacts(OTHER_OWNER)) == 1
    assert len(target.list_contacts(OWNER)) == 1


def test_legacy_contacts_fail_closed_without_an_explicit_owner(
    store: SQLiteArchiveStore,
) -> None:
    archive = ContactArchive(store)
    archive.import_vcards(OWNER, SOURCE_CARD)
    with sqlite3.connect(store.path) as connection:
        connection.execute("DROP TRIGGER contacts_require_owner_insert")
        connection.execute("DROP TRIGGER contacts_require_owner_update")
        row = connection.execute("SELECT id FROM contacts WHERE owner_id = ?", (OWNER,)).fetchone()
        connection.execute("UPDATE contacts SET owner_id = NULL WHERE id = ?", (row[0],))

    assert store.unowned_contact_count() == 1
    with pytest.raises(LegacyOwnershipError):
        archive.ensure_legacy_ownership(None)
    assert store.unowned_contact_count() == 1


def test_legacy_contacts_are_backfilled_only_to_the_configured_owner(
    store: SQLiteArchiveStore,
) -> None:
    archive = ContactArchive(store)
    archive.import_vcards(OWNER, SOURCE_CARD)
    with sqlite3.connect(store.path) as connection:
        connection.execute("DROP TRIGGER contacts_require_owner_insert")
        connection.execute("DROP TRIGGER contacts_require_owner_update")
        row = connection.execute("SELECT id FROM contacts WHERE owner_id = ?", (OWNER,)).fetchone()
        connection.execute("UPDATE contacts SET owner_id = NULL WHERE id = ?", (row[0],))

    archive.ensure_legacy_ownership(OTHER_OWNER)

    assert store.unowned_contact_count() == 0
    assert len(archive.list_contacts(OTHER_OWNER)) == 1
    assert archive.list_contacts(OWNER) == []
