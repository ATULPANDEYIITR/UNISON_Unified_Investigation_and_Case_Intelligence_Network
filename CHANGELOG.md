# Changelog

## 1.5.0 - 2026-12-26

- Added local operator accounts with administrator, investigator, analyst, auditor, and viewer roles.
- Added PBKDF2-HMAC-SHA256 password hashing, per-account salts, five-failure/15-minute lockout, password rotation, and CLI permission checks.
- Added optional SQLCipher database creation, plaintext-to-encrypted copies, encrypted backups, and rekeyed copies using scrypt-derived keys and .keyinfo metadata.
- Added detached hash-only audit/custody checkpoints and prefix verification for externally stored manifests.
- Required SQLCipher and authenticated operators in the hardened container profile; extended CI to exercise encrypted authenticated startup.
- Added tests for role denial, account lockout, encrypted database conversion, backup/rekey, and audit checkpoint integrity.

## 1.4.0 - 2026-12-26

- Added `unison doctor` operational checks for SQLite consistency, schema compatibility, foreign keys, POSIX database permissions where available, and audit/custody hash chains.
- Added workspace and per-case aggregate reports that omit note bodies and evidence contents.
- Added non-root OCI container packaging and hardened Compose configuration with persistent data storage and no published network ports.
- Added container image build and read-only runtime checks to CI.

## 1.3.0 - 2026-12-26

- Added searchable, filterable, bounded pagination for the case register.
- Added a first-class event timeline listing command with event-type filtering and stable pagination.
- Added SQLite insert/update triggers that enforce same-case subject and evidence relationships even for direct SQL writes.
- Corrected case exports to preserve custody append order, including backdated custody events.
- Made multi-table case exports read from a single SQLite snapshot.
- Added regression tests for cross-case relationship writes, timeline queries, case filtering, pagination, and custody export ordering.

## 1.2.0 - 2026-12-22

- Added SHA-256 hash-linked audit and per-evidence chain-of-custody records.
- Added SQLite schema v1-to-v2 migration that backfills hashes in original insertion order without deleting audit or custody rows.
- Added database triggers to reject audit/custody updates and deletes and to reject inserts that do not link to the current chain head.
- Added `unison integrity` to verify audit and custody hash chains and report the first invalid record.
- Changed audit and custody listings/exports to preserve recorded insertion order.
- Added migration, tamper-detection, predecessor-enforcement, and CLI verification tests.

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
