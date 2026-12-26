# UNISON implementation plan

## Project purpose

Provide a local-first application for structuring investigation cases, recording related subjects and events, registering evidence by cryptographic hash, maintaining a custody history, and exporting portable case records.

## Definition of done

- [x] Preserve the original repository state on a backup branch and annotated tag.
- [x] Provide a documented Python package and command-line entry point.
- [x] Store cases, subjects, relationships, timeline events, notes, evidence metadata, custody records, and audit records in SQLite.
- [x] Validate identifiers, enumerated values, text fields, and timezone-aware timestamps.
- [x] Use parameterized SQL, foreign keys, and restrictive local database permissions where supported.
- [x] Reject symbolic-link database paths.
- [x] Register evidence with SHA-256 and byte size without modifying or copying source files.
- [x] Verify evidence source integrity and report missing, changed, and inaccessible files.
- [x] Enforce append-only audit and custody records with SQLite triggers.
- [x] Hash-link the audit log and each evidence item's custody history.
- [x] Reject inserts that do not extend the appropriate hash-chain head.
- [x] Verify audit and custody chains using `unison integrity`.
- [x] Migrate schema v1 databases to v2 without dropping or rewriting the underlying audit/custody content.
- [x] Export case records using export schema version 2.
- [x] Create consistent SQLite online backups with SHA-256 output, integrity checks, and no-overwrite protection.
- [x] Add unit, CLI, migration, and tamper-detection tests.
- [x] Add CI for Python 3.11, 3.12, 3.13, Ruff, Python compilation, C++ build/tests, and README end-to-end smoke checks.
- [x] Document setup, architecture, configuration, backup, security limits, and troubleshooting.
- [x] Add searchable case-register filters with bounded pagination.
- [x] Add event timeline retrieval with type filtering and deterministic pagination.
- [x] Enforce same-case relationship invariants with SQLite insert/update triggers.
- [x] Preserve custody append order in exports and read case exports from one consistent SQLite snapshot.
- [x] Add operational diagnostics for SQLite consistency, schema compatibility, foreign keys, filesystem permissions where available, and hash chains.
- [x] Add workspace and case aggregate reporting without returning note bodies or evidence contents.
- [x] Add a non-root container deployment with read-only root filesystem, persistent data volume, and no network listener.
- [x] Add container image build and runtime smoke tests to continuous integration.
- [x] Add local operator accounts, PBKDF2 password verification, failed-login lockout, and application-layer role permissions.
- [x] Add optional SQLCipher database encryption, passphrase-based key derivation, encrypted backups, and copy-based key rotation.
- [x] Add hash-only audit/custody checkpoints and verification against current chain prefixes.
- [x] Require authenticated operators and SQLCipher encryption in the hardened container profile.
- [ ] Complete the 1.5.0 Python/SQLCipher/container CI matrix and inspect a clean restore/key-recovery drill before release.
- [x] Preserve the original baseline with the `backup-before-agent` branch and tag.
- [x] Publish and verify `v1.2.0` from a commit that passed the full CI matrix.
- [ ] Perform a separate interactive clone inside this execution container. DNS resolution for `github.com` is unavailable; GitHub Actions clean checkouts and the full README install/build/test flow passed.

## Prioritized milestones

1. **Baseline and preservation:** completed; original commit preserved on branch and tag.
2. **Core records:** completed; case, subject, relationship, timeline, and note services are implemented.
3. **Evidence integrity:** completed; hashing, verification, custody, and hash-chain checks are implemented.
4. **Operational interface:** completed; CLI, JSON export, SQLite backup, validation, and local file protections are implemented.
5. **Quality gates:** completed; 21 Python tests pass on three supported Python versions, plus Ruff, compilation, C++ tests, and README smoke check.
6. **Documentation and release:** completed; documentation published, baseline tag verified, and UNISON 1.2.0 release published.
7. **Case register and timeline refinement:** implemented and CI-validated on the development branch.
8. **Operational readiness and container packaging:** implemented and CI-validated on the 1.4.0 development branch.
9. **Operator security and encrypted storage:** implemented on the 1.5.0 development branch; final Python, SQLCipher, container, and recovery validation is required before release.

## Decisions and boundaries

- The repository did not specify a framework or integrations. A Python standard-library CLI with SQLite was selected to keep the application portable and dependency-light.
- The existing C++ target remains a small native build companion. Python is the supported data-management interface.
- Evidence files remain at their original paths. SHA-256 verification detects changes but is not a forensic acquisition process or legal certification.
- Hash chains make local record tampering detectable when a trusted prior chain is retained. A user with unrestricted database access can rewrite the whole database and recompute hashes; independent evidence requires external anchoring.
- The application remains local-first. 1.5.0 adds local CLI identities and application RBAC, not a remote identity provider or network sessions. Direct database/host access can bypass CLI authorization.
- SQLCipher encryption is optional for compatibility; secured deployments should set UNISON_REQUIRE_ENCRYPTION=1 and protect the passphrase and separate key metadata sidecar.
- Detached audit checkpoints require separate administrative custody. The manifest is not digitally signed or remotely timestamped.
- No paid service, external API, repository visibility change, or license change is introduced.
