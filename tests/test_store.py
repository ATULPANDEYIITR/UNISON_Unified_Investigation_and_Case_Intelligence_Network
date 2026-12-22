from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from unison.store import CaseStore, NotFoundError, ValidationError


class CaseStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = CaseStore(self.root / "unison.sqlite3")
        self.case = self.store.create_case("UN-2026-001", "Sample investigation", actor="tester")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_create_case_and_duplicate_number(self) -> None:
        self.assertEqual(self.case["status"], "open")
        self.assertEqual(self.store.get_case("UN-2026-001")["id"], self.case["id"])
        with self.assertRaises(ValidationError):
            self.store.create_case("un-2026-001", "Duplicate")

    def test_validation_and_timezone_requirement(self) -> None:
        with self.assertRaises(ValidationError):
            self.store.create_case("bad number!", "Invalid")
        with self.assertRaises(ValidationError):
            self.store.add_event(self.case["id"], "interview", "Description", occurred_at="2026-01-01T12:00:00")

    def test_case_status_and_audit(self) -> None:
        updated = self.store.set_case_status(self.case["id"], "in_progress", actor="investigator")
        self.assertEqual(updated["status"], "in_progress")
        audit = self.store.list_audit(self.case["id"])
        self.assertGreaterEqual(len(audit), 2)
        self.assertEqual(audit[0]["action"], "case.status_changed")

    def test_subject_network_link(self) -> None:
        first = self.store.add_subject(self.case["id"], "person", "Subject A")
        second = self.store.add_subject(self.case["id"], "organization", "Organization B")
        link = self.store.link_subjects(self.case["id"], first["id"], second["id"], "associated with")
        self.assertEqual(link["source_subject_id"], first["id"])
        self.assertEqual(len(self.store.list_relationships(self.case["id"])), 1)
        with self.assertRaises(ValidationError):
            self.store.link_subjects(self.case["id"], first["id"], first["id"], "self link")

    def test_evidence_hash_and_custody_append_only(self) -> None:
        source = self.root / "evidence.bin"
        source.write_bytes(b"sample-evidence\x00payload")
        record = self.store.add_evidence(self.case["id"], "Sample file", source, acquired_by="tester")
        expected = hashlib.sha256(source.read_bytes()).hexdigest()
        self.assertEqual(record["sha256"], expected)
        self.assertTrue(self.store.verify_evidence(self.case["id"])[0]["ok"])
        custody = self.store.add_custody_entry(record["id"], "transferred", "custodian", notes="Secure handoff")
        self.assertEqual(custody["action"], "transferred")
        self.assertEqual(len(self.store.list_custody(record["id"])), 2)
        connection = sqlite3.connect(self.root / "unison.sqlite3")
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE custody_entries SET notes = 'tampered' WHERE id = ?", (custody["id"],))
            connection.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM audit_log")
            connection.rollback()
        finally:
            connection.close()

    def test_integrity_detects_source_change(self) -> None:
        source = self.root / "evidence.txt"
        source.write_text("original", encoding="utf-8")
        self.store.add_evidence(self.case["id"], "Document", source, acquired_by="tester")
        source.write_text("changed", encoding="utf-8")
        result = self.store.verify_evidence(self.case["id"])[0]
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "digest_or_size_mismatch")

    def test_evidence_rejects_symlink(self) -> None:
        source = self.root / "real.txt"
        source.write_text("content", encoding="utf-8")
        link = self.root / "link.txt"
        link.symlink_to(source)
        with self.assertRaises(ValidationError):
            self.store.add_evidence(self.case["id"], "Link", link, acquired_by="tester")

    def test_export_contains_related_records(self) -> None:
        self.store.add_subject(self.case["id"], "asset", "Laptop")
        self.store.add_event(self.case["id"], "observation", "Device observed", location="Office")
        self.store.add_note(self.case["id"], "Initial note", author="tester")
        exported = self.store.export_case(self.case["id"])
        self.assertEqual(exported["schema_version"], 1)
        self.assertEqual(len(exported["subjects"]), 1)
        self.assertEqual(len(exported["events"]), 1)
        self.assertEqual(len(exported["notes"]), 1)
        json.dumps(exported)

    def test_in_memory_database_survives_short_lived_sessions(self) -> None:
        store = CaseStore(":memory:")
        case = store.create_case("MEM-001", "In-memory case")
        self.assertEqual(store.get_case("MEM-001")["id"], case["id"])

    def test_database_backup_is_consistent_and_never_overwrites(self) -> None:
        target = self.root / "backups" / "unison-copy.sqlite3"
        result = self.store.backup(target)
        self.assertEqual(result["integrity"], "ok")
        self.assertEqual(result["sha256"], hashlib.sha256(target.read_bytes()).hexdigest())
        connection = sqlite3.connect(target)
        try:
            row = connection.execute("SELECT case_number FROM cases").fetchone()
            self.assertEqual(row[0], "UN-2026-001")
        finally:
            connection.close()
        with self.assertRaises(ValidationError):
            self.store.backup(target)
        with self.assertRaises(ValidationError):
            self.store.backup(self.root / "unison.sqlite3")

    def test_database_rejects_symlink(self) -> None:
        target = self.root / "real-database.sqlite3"
        target.write_bytes(b"")
        link = self.root / "linked-database.sqlite3"
        link.symlink_to(target)
        with self.assertRaises(ValidationError):
            CaseStore(link)

    def test_unknown_case_raises(self) -> None:
        with self.assertRaises(NotFoundError):
            self.store.get_case("does-not-exist")


if __name__ == "__main__":
    unittest.main()
