from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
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
