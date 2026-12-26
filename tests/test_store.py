from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from unison.store import (
    AuthenticationError,
    AuthorizationError,
    CaseStore,
    NotFoundError,
    ValidationError,
)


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
        self.assertTrue(self.store.verify_chains()["ok"])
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
        self.assertEqual(exported["schema_version"], 2)
        self.assertEqual(len(exported["subjects"]), 1)
        self.assertEqual(len(exported["events"]), 1)
        self.assertEqual(len(exported["notes"]), 1)
        json.dumps(exported)

    def test_in_memory_database_survives_short_lived_sessions(self) -> None:
        store = CaseStore(":memory:")
        case = store.create_case("MEM-001", "In-memory case")
        self.assertEqual(store.get_case("MEM-001")["id"], case["id"])

    def test_audit_and_custody_hash_chains_verify_after_writes(self) -> None:
        source = self.root / "chain-evidence.txt"
        source.write_text("chain evidence", encoding="utf-8")
        evidence = self.store.add_evidence(self.case["id"], "Chain evidence", source, acquired_by="tester")
        self.store.add_custody_entry(evidence["id"], "transferred", "custodian")
        result = self.store.verify_chains()
        self.assertTrue(result["ok"])
        self.assertEqual(result["audit"]["entries"], 3)
        self.assertEqual(result["custody"]["entries"], 2)
        self.assertEqual(result["custody"]["evidence_chains"], 1)

    def test_hash_chain_detects_audit_tampering(self) -> None:
        connection = sqlite3.connect(self.root / "unison.sqlite3")
        try:
            connection.execute("DROP TRIGGER audit_log_no_update")
            connection.execute(
                "UPDATE audit_log SET action = 'tampered' WHERE id = "
                "(SELECT id FROM audit_log ORDER BY rowid LIMIT 1)"
            )
            connection.commit()
        finally:
            connection.close()
        result = self.store.verify_chains()
        self.assertFalse(result["ok"])
        self.assertFalse(result["audit"]["ok"])
        self.assertIsNotNone(result["audit"]["first_invalid_id"])

    def test_hash_chain_detects_custody_tampering(self) -> None:
        source = self.root / "custody-evidence.txt"
        source.write_text("custody evidence", encoding="utf-8")
        evidence = self.store.add_evidence(self.case["id"], "Custody evidence", source, acquired_by="tester")
        connection = sqlite3.connect(self.root / "unison.sqlite3")
        try:
            connection.execute("DROP TRIGGER custody_no_update")
            connection.execute(
                "UPDATE custody_entries SET notes = 'tampered' WHERE evidence_id = ?",
                (evidence["id"],),
            )
            connection.commit()
        finally:
            connection.close()
        result = self.store.verify_chains()
        self.assertFalse(result["ok"])
        self.assertFalse(result["custody"]["ok"])

    def test_v1_database_migrates_without_losing_audit_or_custody(self) -> None:
        legacy_path = self.root / "legacy-v1.sqlite3"
        connection = sqlite3.connect(legacy_path)
        try:
            connection.executescript("""
                CREATE TABLE audit_log (
                    id TEXT PRIMARY KEY, case_id TEXT, actor TEXT NOT NULL, action TEXT NOT NULL,
                    entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, details_json TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                );
                CREATE TABLE custody_entries (
                    id TEXT PRIMARY KEY, evidence_id TEXT NOT NULL, action TEXT NOT NULL,
                    actor TEXT NOT NULL, occurred_at TEXT NOT NULL, notes TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                INSERT INTO audit_log VALUES (
                    'legacy-audit-1', NULL, 'legacy-user', 'case.created', 'case',
                    'legacy-case', '{}', '2026-01-01T00:00:00Z'
                );
                INSERT INTO audit_log VALUES (
                    'legacy-audit-2', NULL, 'legacy-user', 'case.status_changed', 'case',
                    'legacy-case', '{"to":"closed"}', '2026-01-01T00:01:00Z'
                );
                INSERT INTO custody_entries VALUES (
                    'legacy-custody-1', 'legacy-evidence', 'acquired', 'legacy-user',
                    '2026-01-01T00:00:00Z', 'Initial registration', '2026-01-01T00:00:00Z'
                );
                INSERT INTO custody_entries VALUES (
                    'legacy-custody-2', 'legacy-evidence', 'transferred', 'legacy-user',
                    '2026-01-01T00:02:00Z', 'Legacy handoff', '2026-01-01T00:02:00Z'
                );
                PRAGMA user_version = 1;
            """)
        finally:
            connection.close()

        migrated = CaseStore(legacy_path)
        result = migrated.verify_chains()
        self.assertTrue(result["ok"])
        self.assertEqual(result["audit"]["entries"], 2)
        self.assertEqual(result["custody"]["entries"], 2)

        connection = sqlite3.connect(legacy_path)
        try:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 3)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0], 2)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM custody_entries").fetchone()[0], 2)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE audit_log SET actor = 'blocked' WHERE id = 'legacy-audit-1'")
            connection.rollback()
        finally:
            connection.close()

    def test_hash_chain_triggers_reject_incorrect_predecessors(self) -> None:
        connection = sqlite3.connect(self.root / "unison.sqlite3")
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO audit_log "
                    "(id,case_id,actor,action,entity_type,entity_id,details_json,occurred_at,previous_hash,entry_hash) "
                    "VALUES ('bad-chain-entry',NULL,'tester','tamper','test','test','{}','2026-01-01T00:00:00Z','wrong','bad')"
                )
            connection.rollback()
        finally:
            connection.close()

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

    def test_case_search_priority_and_pagination(self) -> None:
        self.store.create_case("UN-2026-002", "Fraud review", priority="high", actor="tester")
        self.store.create_case("UN-2026-003", "Vehicle review", priority="low", actor="tester")

        matches = self.store.list_cases(priority="high", query="FRAUD")
        self.assertEqual([item["case_number"] for item in matches], ["UN-2026-002"])

        first_page = self.store.list_cases(limit=1, offset=0)
        second_page = self.store.list_cases(limit=1, offset=1)
        self.assertEqual(len(first_page), 1)
        self.assertEqual(len(second_page), 1)
        self.assertNotEqual(first_page[0]["id"], second_page[0]["id"])

        with self.assertRaises(ValidationError):
            self.store.list_cases(limit=0)
        with self.assertRaises(ValidationError):
            self.store.list_cases(offset=-1)

    def test_event_listing_filter_and_pagination(self) -> None:
        self.store.add_event(self.case["id"], "interview", "Second interview",
                             occurred_at="2026-01-03T10:00:00Z")
        self.store.add_event(self.case["id"], "observation", "An observation",
                             occurred_at="2026-01-01T10:00:00Z")
        self.store.add_event(self.case["id"], "interview", "First interview",
                             occurred_at="2026-01-02T10:00:00Z")

        interviews = self.store.list_events(self.case["id"], event_type="interview")
        self.assertEqual([item["description"] for item in interviews],
                         ["First interview", "Second interview"])
        self.assertEqual(len(self.store.list_events(self.case["id"], limit=1, offset=1)), 1)

        with self.assertRaises(ValidationError):
            self.store.list_events(self.case["id"], limit=501)

    def test_relationship_database_constraints_enforce_same_case(self) -> None:
        local_source = self.store.add_subject(self.case["id"], "person", "Local source")
        local_target = self.store.add_subject(self.case["id"], "asset", "Local target")
        other_case = self.store.create_case("UN-OTHER-001", "Other case", actor="tester")
        foreign_subject = self.store.add_subject(other_case["id"], "person", "Foreign subject")

        evidence_path = self.root / "foreign-evidence.txt"
        evidence_path.write_text("foreign evidence", encoding="utf-8")
        foreign_evidence = self.store.add_evidence(
            other_case["id"], "Foreign evidence", evidence_path, acquired_by="tester"
        )

        connection = sqlite3.connect(self.root / "unison.sqlite3")
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO relationships VALUES(?,?,?,?,?,?,?)",
                    ("bad-subject-link", self.case["id"], local_source["id"],
                     foreign_subject["id"], "invalid", None, "2026-01-01T00:00:00Z"),
                )
            connection.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO relationships VALUES(?,?,?,?,?,?,?)",
                    ("bad-evidence-link", self.case["id"], local_source["id"],
                     local_target["id"], "invalid", foreign_evidence["id"],
                     "2026-01-01T00:00:00Z"),
                )
            connection.rollback()
        finally:
            connection.close()

        valid = self.store.link_subjects(
            self.case["id"], local_source["id"], local_target["id"], "valid"
        )
        connection = sqlite3.connect(self.root / "unison.sqlite3")
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE relationships SET target_subject_id = ? WHERE id = ?",
                    (foreign_subject["id"], valid["id"]),
                )
            connection.rollback()
        finally:
            connection.close()

    def test_export_preserves_custody_append_order(self) -> None:
        source = self.root / "backdated-custody.txt"
        source.write_text("custody history", encoding="utf-8")
        evidence = self.store.add_evidence(
            self.case["id"], "Custody history", source, acquired_by="tester"
        )
        later_record = self.store.add_custody_entry(
            evidence["id"], "accessed", "tester",
            occurred_at="2000-01-01T00:00:00Z",
        )

        exported = self.store.export_case(self.case["id"])
        exported_entries = exported["evidence"][0]["custody"]
        listed_entries = self.store.list_custody(evidence["id"])
        self.assertEqual(
            [item["id"] for item in exported_entries],
            [item["id"] for item in listed_entries],
        )
        self.assertEqual(exported_entries[-1]["id"], later_record["id"])

    def test_health_check_reports_database_and_hash_chain_status(self) -> None:
        result = self.store.health_check()
        self.assertTrue(result["ok"])
        self.assertEqual(result["schema_version"], 3)
        self.assertTrue(result["checks"]["sqlite_quick_check"])
        self.assertTrue(result["checks"]["foreign_keys_enabled"])
        self.assertTrue(result["checks"]["foreign_key_consistency"])
        self.assertTrue(result["checks"]["audit_chain"])
        self.assertTrue(result["checks"]["custody_chains"])

    def test_workspace_report_aggregates_records_without_note_bodies(self) -> None:
        self.store.add_subject(self.case["id"], "person", "Subject A")
        self.store.add_event(self.case["id"], "observation", "Recorded event")
        self.store.add_note(self.case["id"], "Sensitive body that must not appear", author="tester")

        report = self.store.generate_report()
        self.assertEqual(report["scope"], "workspace")
        self.assertEqual(report["totals"]["cases"], 1)
        self.assertEqual(report["totals"]["subjects"], 1)
        self.assertEqual(report["totals"]["events"], 1)
        self.assertEqual(report["cases_by_status"]["open"], 1)
        self.assertNotIn("Sensitive body that must not appear", json.dumps(report))

    def test_case_report_contains_only_aggregate_note_information(self) -> None:
        self.store.add_subject(self.case["id"], "organization", "Organization A")
        self.store.add_note(self.case["id"], "Private case note text", author="tester")

        report = self.store.generate_report("UN-2026-001")
        self.assertEqual(report["scope"], "case")
        self.assertEqual(report["case"]["case_number"], "UN-2026-001")
        self.assertEqual(report["counts"]["subjects"], 1)
        self.assertEqual(report["counts"]["notes"], 1)
        self.assertEqual(report["subjects_by_kind"], {"organization": 1})
        self.assertNotIn("Private case note text", json.dumps(report))

    def test_operator_bootstrap_authentication_and_role_permissions(self) -> None:
        admin = self.store.bootstrap_admin("unison-admin", "An administrator password 2026!")
        self.assertEqual(admin["role"], "administrator")
        self.assertNotIn("password_hash", admin)

        analyst = self.store.create_user(
            "case-analyst", "An analyst password 2026!", "analyst", actor="unison-admin"
        )
        self.assertEqual(analyst["role"], "analyst")
        principal = self.store.authenticate_user("case-analyst", "An analyst password 2026!")
        self.store.authorize(principal, "case.read")
        with self.assertRaises(AuthorizationError):
            self.store.authorize(principal, "case.create")

        with self.assertRaises(AuthenticationError):
            self.store.authenticate_user("case-analyst", "incorrect password")

        admin_principal = self.store.authenticate_user("unison-admin", "An administrator password 2026!")
        self.store.set_authenticated_password(admin_principal, "A replacement password 2026!")
        with self.assertRaises(AuthenticationError):
            self.store.authenticate_user("unison-admin", "An administrator password 2026!")
        self.assertEqual(
            self.store.authenticate_user("unison-admin", "A replacement password 2026!")["role"],
            "administrator",
        )
        with self.assertRaises(ValidationError):
            self.store.set_user_active("unison-admin", False, actor="unison-admin")
        with self.assertRaises(ValidationError):
            self.store.set_user_role("unison-admin", "auditor", actor="unison-admin")

        listed = self.store.list_users(actor="unison-admin")
        self.assertEqual({item["username"] for item in listed}, {"unison-admin", "case-analyst"})
        self.assertTrue(all("password_hash" not in item for item in listed))

    def test_failed_login_counter_and_temporary_lockout(self) -> None:
        password = "Lockout test password 2026!"
        self.store.bootstrap_admin("lock-admin", password)
        for _ in range(5):
            with self.assertRaises(AuthenticationError):
                self.store.authenticate_user("lock-admin", "wrong password")
        users = self.store.list_users(actor="lock-admin")
        locked_user = next(item for item in users if item["username"] == "lock-admin")
        self.assertEqual(locked_user["failed_attempts"], 5)
        self.assertTrue(locked_user["locked_until"])
        with self.assertRaises(AuthenticationError):
            self.store.authenticate_user("lock-admin", password)

    def test_anchor_rejects_malformed_nested_metadata(self) -> None:
        manifest = self.store.make_anchor_manifest()
        malformed = {**manifest, "audit": "not-an-object"}
        payload = {key: value for key, value in malformed.items() if key != "anchor_sha256"}
        malformed["anchor_sha256"] = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            self.store.verify_anchor_manifest(malformed)["reason"],
            "invalid_anchor_structure",
        )

    def test_password_and_database_passphrase_reject_nul(self) -> None:
        with self.assertRaises(ValidationError):
            self.store.bootstrap_admin("nul-admin", "Valid password prefix\x00suffix")
        from unison.crypto import EncryptionError, _validate_passphrase
        with self.assertRaises(EncryptionError):
            _validate_passphrase("Valid passphrase\x00suffix")

    def test_audit_anchor_accepts_appends_and_detects_prefix_tampering(self) -> None:
        self.store.add_event(self.case["id"], "observation", "Before the checkpoint")
        manifest = self.store.make_anchor_manifest()
        self.assertTrue(self.store.verify_anchor_manifest(manifest)["ok"])

        self.store.add_note(self.case["id"], "Appended after the checkpoint", author="tester")
        extended = self.store.verify_anchor_manifest(manifest)
        self.assertTrue(extended["ok"])
        self.assertGreater(extended["current_audit_entries"], extended["anchored_audit_entries"])

        corrupted = dict(manifest)
        corrupted["anchor_sha256"] = "0" * 64
        self.assertEqual(self.store.verify_anchor_manifest(corrupted)["reason"], "anchor_digest_invalid")

    def test_audit_anchor_detects_database_rewrite(self) -> None:
        manifest = self.store.make_anchor_manifest()
        connection = sqlite3.connect(self.root / "unison.sqlite3")
        try:
            connection.execute("DROP TRIGGER audit_log_no_update")
            connection.execute("UPDATE audit_log SET action = 'rewritten' WHERE id = "
                               "(SELECT id FROM audit_log ORDER BY rowid LIMIT 1)")
            connection.commit()
        finally:
            connection.close()
        result = self.store.verify_anchor_manifest(manifest)
        self.assertFalse(result["ok"])
        self.assertIn(result["reason"], {"audit_chain_invalid", "audit_checkpoint_mismatch"})

    def test_unknown_case_raises(self) -> None:
        with self.assertRaises(NotFoundError):
            self.store.get_case("does-not-exist")


if __name__ == "__main__":
    unittest.main()
