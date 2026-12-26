from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from unison.cli import main


class CLITests(unittest.TestCase):
    def test_cli_initializes_and_creates_case(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "cli.sqlite3")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["--db", database, "init"]), 0)
                self.assertEqual(main(["--db", database, "--actor", "tester", "case", "create",
                                       "--number", "CLI-001", "--title", "CLI Case"]), 0)
            lines = output.getvalue().strip().splitlines()
            self.assertTrue(any('"status": "ready"' in line for line in lines))
            self.assertTrue(any('"case_number": "CLI-001"' in line for line in lines))

    def test_cli_backup_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "cli.sqlite3")
            output = Path(directory) / "backup.sqlite3"
            self.assertEqual(main(["--db", database, "case", "create", "--number", "BKP-001",
                                   "--title", "Backup test"]), 0)
            self.assertEqual(main(["--db", database, "backup", "--output", str(output)]), 0)
            self.assertTrue(output.is_file())

    def test_integrity_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "integrity.sqlite3")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["--db", database, "case", "create", "--number", "INT-001",
                                       "--title", "Integrity test"]), 0)
                self.assertEqual(main(["--db", database, "integrity"]), 0)
            self.assertIn('"ok": true', output.getvalue())

    def test_cli_event_timeline_list(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "events.sqlite3")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([
                    "--db", database, "case", "create",
                    "--number", "CLI-EVENT-001", "--title", "Timeline test",
                ]), 0)
                self.assertEqual(main([
                    "--db", database, "event", "add", "CLI-EVENT-001",
                    "--type", "interview", "--description", "Interview entry",
                    "--occurred-at", "2026-01-01T10:00:00Z",
                ]), 0)
                self.assertEqual(main([
                    "--db", database, "event", "add", "CLI-EVENT-001",
                    "--type", "observation", "--description", "Observation entry",
                    "--occurred-at", "2026-01-02T10:00:00Z",
                ]), 0)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main([
                    "--db", database, "event", "list", "CLI-EVENT-001",
                    "--type", "interview", "--limit", "10", "--offset", "0",
                ]), 0)
            import json
            events = json.loads(output.getvalue())
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["description"], "Interview entry")

    def test_doctor_and_workspace_report_commands(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "operations.sqlite3")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["--db", database, "case", "create",
                                       "--number", "OPS-001", "--title", "Operations"]), 0)
                self.assertEqual(main(["--db", database, "doctor"]), 0)
                self.assertEqual(main(["--db", database, "report"]), 0)
                self.assertEqual(main(["--db", database, "report", "OPS-001"]), 0)

            rendered = output.getvalue()
            self.assertIn('"ok": true', rendered)
            self.assertIn('"scope": "workspace"', rendered)
            self.assertIn('"scope": "case"', rendered)
            self.assertIn('"OPS-001"', rendered)

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--db", database, "doctor", "--quiet"]), 0)

    def test_cli_operator_bootstrap_authentication_and_rbac(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "authenticated.sqlite3")
            admin_password = "Administrator password 2026!"
            analyst_password = "Analyst password 2026!"

            with patch.dict(os.environ, {"UNISON_AUTH_PASSWORD": admin_password}, clear=False):
                self.assertEqual(main([
                    "--db", database, "auth", "bootstrap", "--admin-username", "root-admin",
                ]), 0)

            with patch.dict(os.environ, {
                "UNISON_AUTH_PASSWORD": admin_password,
                "UNISON_NEW_AUTH_PASSWORD": analyst_password,
            }, clear=False):
                self.assertEqual(main([
                    "--db", database, "--username", "root-admin",
                    "auth", "add-user", "case-analyst", "--role", "analyst",
                ]), 0)

            with patch.dict(os.environ, {"UNISON_AUTH_PASSWORD": analyst_password}, clear=False):
                error = io.StringIO()
                with contextlib.redirect_stderr(error):
                    result = main([
                        "--db", database, "--username", "case-analyst", "case", "create",
                        "--number", "AUTH-001", "--title", "Unauthorized write",
                    ])
                self.assertEqual(result, 2)
                self.assertIn("does not have permission", error.getvalue())

            with patch.dict(os.environ, {"UNISON_AUTH_PASSWORD": admin_password}, clear=False):
                self.assertEqual(main([
                    "--db", database, "--username", "root-admin", "case", "create",
                    "--number", "AUTH-002", "--title", "Authorized write",
                ]), 0)
                self.assertEqual(main([
                    "--db", database, "--username", "root-admin",
                    "auth", "add-user", "case-viewer", "--role", "viewer",
                ]), 0)

            with patch.dict(os.environ, {
                "UNISON_AUTH_PASSWORD": "A separate viewer password 2026!",
            }, clear=False):
                error = io.StringIO()
                with contextlib.redirect_stderr(error):
                    result = main([
                        "--db", database, "--username", "case-viewer",
                        "case", "show", "AUTH-002",
                    ])
                self.assertEqual(result, 2)
                self.assertIn("does not have permission", error.getvalue())

    def test_cli_detached_anchor_create_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "anchor.sqlite3")
            anchor_path = Path(directory) / "external-checkpoint.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([
                    "--db", database, "case", "create",
                    "--number", "ANCH-001", "--title", "Anchor test",
                ]), 0)
                self.assertEqual(main([
                    "--db", database, "anchor", "create", "--output", str(anchor_path),
                ]), 0)
                self.assertEqual(main([
                    "--db", database, "note", "add", "ANCH-001", "--body", "A post-anchor note",
                ]), 0)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main([
                    "--db", database, "anchor", "verify", "--input", str(anchor_path),
                ]), 0)
            self.assertIn('"anchor_is_valid_prefix"', output.getvalue())

    def test_cli_crypto_init_requires_optional_cipher_driver(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "encrypted.sqlite3")
            from importlib.util import find_spec
            if find_spec("sqlcipher3") is None:
                error = io.StringIO()
                with contextlib.redirect_stderr(error):
                    with patch.dict(os.environ, {"UNISON_DB_PASSPHRASE": "Long database passphrase 2026!"}, clear=False):
                        self.assertEqual(main(["--db", database, "crypto", "init"]), 2)
                self.assertIn("optional dependency", error.getvalue())

    def test_invalid_command_data_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                result = main(["--db", str(Path(directory) / "db.sqlite3"), "case", "create",
                               "--number", "bad value", "--title", "Invalid"])
            self.assertEqual(result, 2)
            self.assertIn("error:", error.getvalue())


if __name__ == "__main__":
    unittest.main()
