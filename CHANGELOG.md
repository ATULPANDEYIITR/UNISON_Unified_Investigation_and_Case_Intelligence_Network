# Changelog

## 1.1.0 - 2026-12-22

- Added consistent SQLite database backups using the SQLite online backup API.
- Added backup integrity checks, SHA-256 reporting, restrictive file permissions where supported, and destination no-overwrite protection.
- Rejected symlink database paths and ensured new database files are created with restrictive permissions where supported.
- Improved evidence verification so operating-system read errors are reported as failed verification results.
- Added backup and database-path security tests and documented backup/restore handling boundaries.
- Added automated post-CI backup tagging and release publication.

## 1.0.0 - 2026-12-22

- Replaced initialization-only Python output with a local-first case intelligence CLI.
- Added SQLite persistence for cases, subjects, relationships, events, notes, evidence metadata, custody history, and audit records.
- Added SHA-256 evidence registration and source integrity checks.
- Added case JSON export, input validation, and local database permission safeguards.
- Added automated tests, native build checks, and GitHub Actions CI.
- Documented setup, configuration, architecture, safe use, limitations, and troubleshooting.
