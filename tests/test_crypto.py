from __future__ import annotations

import json
import os
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path

from unison.crypto import (
    KEY_INFO_VERSION,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    EncryptionError,
    _read_key_info,
    create_encrypted_database,
    encrypt_database_copy,
    key_info_path,
)
from unison.store import CaseStore, ValidationError


class EncryptionMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.database = self.root / "metadata.sqlite3"
        self.metadata = key_info_path(self.database)
        self.valid_info = {
            "format_version": KEY_INFO_VERSION,
            "kdf": "scrypt",
            "n": SCRYPT_N,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "salt": "11" * 16,
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_metadata(self, content: str) -> None:
        self.metadata.write_text(content, encoding="utf-8")
        if os.name == "posix":
            self.metadata.chmod(0o600)

    def test_reads_valid_owner_only_metadata(self) -> None:
        self._write_metadata(json.dumps(self.valid_info))
        self.assertEqual(_read_key_info(self.database), self.valid_info)

    def test_rejects_oversized_metadata(self) -> None:
        self._write_metadata(json.dumps(self.valid_info) + (" " * 5000))
        with self.assertRaises(EncryptionError):
            _read_key_info(self.database)

    def test_rejects_symlink_metadata(self) -> None:
        target = self.root / "target.json"
        target.write_text(json.dumps(self.valid_info), encoding="utf-8")
        self.metadata.symlink_to(target)
        with self.assertRaises(EncryptionError):
            _read_key_info(self.database)

    @unittest.skipUnless(os.name == "posix", "POSIX file mode checks are platform-specific")
    def test_rejects_metadata_readable_by_group_or_other(self) -> None:
        self.metadata.write_text(json.dumps(self.valid_info), encoding="utf-8")
        self.metadata.chmod(0o644)
        with self.assertRaises(EncryptionError):
            _read_key_info(self.database)


@unittest.skipUnless(find_spec("sqlcipher3"), "optional SQLCipher dependency is not installed")
class EncryptedDatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_create_encrypt_backup_and_rekey_database(self) -> None:
        database = self.root / "encrypted.sqlite3"
        first_passphrase = "Correct horse battery staple 2026!"
        create_encrypted_database(database, first_passphrase)

        store = CaseStore(database, encryption_passphrase=first_passphrase)
        case = store.create_case("ENC-001", "Encrypted database case", actor="admin")
        self.assertTrue(store.health_check()["ok"])
        self.assertTrue(store.health_check()["database_encrypted"])
        self.assertNotEqual(database.read_bytes()[:16], b"SQLite format 3\x00")

        with self.assertRaises(ValidationError):
            CaseStore(database, encryption_passphrase="Incorrect passphrase 2026!")

        backup_path = self.root / "encrypted-backup.sqlite3"
        backup = store.backup(backup_path)
        self.assertTrue(backup["encrypted"])
        self.assertTrue(key_info_path(backup_path).is_file())
        backup_store = CaseStore(backup_path, encryption_passphrase=first_passphrase)
        self.assertEqual(backup_store.get_case("ENC-001")["id"], case["id"])

        rekey_path = self.root / "rekeyed.sqlite3"
        second_passphrase = "Another secure database key 2026!"
        store.create_encrypted_copy(rekey_path, second_passphrase)
        rekeyed_store = CaseStore(rekey_path, encryption_passphrase=second_passphrase)
        self.assertEqual(rekeyed_store.get_case("ENC-001")["id"], case["id"])
        with self.assertRaises(ValidationError):
            CaseStore(rekey_path, encryption_passphrase=first_passphrase)

    def test_encrypt_existing_plaintext_database_copy(self) -> None:
        plaintext = self.root / "plain.sqlite3"
        plain_store = CaseStore(plaintext)
        plain_store.create_case("MIG-001", "Plaintext source", actor="tester")

        encrypted = self.root / "converted.sqlite3"
        passphrase = "Database conversion passphrase 2026!"
        result = encrypt_database_copy(plaintext, encrypted, passphrase)
        self.assertTrue(result["encrypted"])
        self.assertTrue(key_info_path(encrypted).is_file())
        encrypted_store = CaseStore(encrypted, encryption_passphrase=passphrase)
        self.assertEqual(encrypted_store.get_case("MIG-001")["title"], "Plaintext source")
        self.assertEqual(plain_store.get_case("MIG-001")["title"], "Plaintext source")


if __name__ == "__main__":
    unittest.main()
