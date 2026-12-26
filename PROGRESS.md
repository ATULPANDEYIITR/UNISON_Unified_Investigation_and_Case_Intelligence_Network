# Development progress

## Baseline and repository access

- Repository: `ATULPANDEYIITR/UNISON_Unified_Investigation_and_Case_Intelligence_Network`.
- Default branch: `main`.
- Original baseline: `c877a80355b461b943e115a99891a7744b472f56`.
- Repository read/write permissions were confirmed.
- Original starter state is preserved on branch and annotated tag `backup-before-agent`; the tag resolves to the exact baseline commit.
- The initial repository had only print-only Python/C++ starter programs, a README, CMake file, and gitignore. No package metadata, tests, CI, or functional application existed.

## Application capabilities

- [x] Case management: create, list, inspect, and update case status.
- [x] Subject and relationship records, including optional evidence-linked relationships.
- [x] Timezone-aware event timeline and append-only notes.
- [x] Evidence registration with SHA-256 digest and byte size, without copying or modifying the source file.
- [x] Evidence integrity verification with missing, inaccessible, and changed-source results.
- [x] Append-only custody history and audit records.
- [x] JSON case export.
- [x] Consistent SQLite online backup with integrity check, SHA-256 output, restrictive permissions where supported, and no-overwrite protection.
- [x] Database symbolic-link path rejection and SQLite foreign-key enforcement.
- [x] SHA-256 hash-linked global audit chain and per-evidence custody chains.
- [x] Hash-chain predecessor triggers and `unison integrity` verification command.
- [x] Schema v1-to-v2 migration that backfills existing audit/custody rows in insertion order without deleting records.
- [x] Export schema version 2, reflecting the hash-chain fields.
- [x] Python CLI, package entry point, and C++17 companion.
- [x] README, SECURITY, PLAN, PROGRESS, CHANGELOG, and environment example.
- [x] CI release publisher with a successful-main-push guard and tag-existence check.

## Latest verification

- [x] GitHub Actions CI run **51089536000** passed on release commit `6fbecd588cb64d1742ce8bc40739c38dc2b74f98`.
- [x] 21 Python unit and CLI tests passed on Python 3.11, 3.12, and 3.13, including v1-to-v2 migration, hash-chain tampering, predecessor enforcement, and CLI integrity verification.
- [x] Ruff linting and Python compilation passed in all three Python matrix jobs.
- [x] C++17 CMake configure/build and both CTest checks passed.
- [x] README quick-start end-to-end smoke test passed with synthetic data: case, subjects, relationships, timeline, notes, evidence hashing, custody, audit, chain verification, JSON export, SQLite backup, and no-overwrite protection.
- [x] GitHub Actions run **51089967526** passed on the final workflow commit `52f975383a4c3cd76a33d607572845792508bd30`; all five jobs succeeded.
- [x] Local initial reconstruction checks passed. A separate interactive `git clone` inside the execution container could not be completed because the container could not resolve `github.com`. GitHub Actions successfully performed clean remote checkouts and the full install/build/test sequence.

## Release and backup verification

- [x] Backup branch `backup-before-agent` and annotated tag `backup-before-agent` both preserve original commit `c877a80355b461b943e115a99891a7744b472f56`.
- [x] Version tag `v1.1.0` and release were published.
- [x] Version tag `v1.2.0` points to the CI-tested release commit `6fbecd588cb64d1742ce8bc40739c38dc2b74f98`.
- [x] GitHub release **UNISON 1.2.0** is published: https://github.com/ATULPANDEYIITR/UNISON_Unified_Investigation_and_Case_Intelligence_Network/releases/tag/v1.2.0
- [x] Release publisher run **51089710559** completed successfully after validating the successful main-branch CI event, the package/Python/CMake version agreement, and the existing baseline backup tag.
- [x] The release workflow's explicit source-event preflight and tag-existence guard are part of the current `main` branch.
- [x] Latest `main` commit: `52f975383a4c3cd76a33d607572845792508bd30`.

## 1.3.0 development branch

- [x] Added searchable case-register filters for status, priority, and text query, with bounded limit/offset pagination.
- [x] Added event timeline listing with type filtering and deterministic occurrence-time ordering.
- [x] Added database triggers that reject relationships whose subjects or linked evidence belong to another case.
- [x] Corrected custody export ordering to match append-only chain order, including backdated entries.
- [x] Made case exports read from one SQLite snapshot.
- [x] Added regression tests for the new data-integrity and query behavior.
- [ ] Pull-request CI and clean-environment validation pending.

## 1.4.0 operational deployment slice

- [x] Added `unison doctor` diagnostics for SQLite quick-check, schema version, foreign-key enforcement and consistency, POSIX permission checks where available, and audit/custody hash chains.
- [x] Added workspace and per-case aggregate reports without exposing note bodies or evidence contents.
- [x] Added a non-root OCI image and hardened Docker Compose configuration with a persistent volume, read-only root filesystem, dropped capabilities, no-new-privileges, and no published ports.
- [x] Added Docker build and read-only runtime smoke checks to CI.
- [ ] Latest pull-request CI validation pending.

## 1.5.0 operator security and encrypted storage

- [x] Added local operator accounts with administrator, investigator, analyst, auditor, and viewer roles.
- [x] Added PBKDF2-HMAC-SHA256 password hashes with per-account salts, 600,000 iterations, five-failure/15-minute lockout, and password rotation.
- [x] Added CLI permission checks for case, subject, timeline, evidence, audit, backup, health, anchor, and account-management commands.
- [x] Added optional SQLCipher database encryption with scrypt-derived keys and a separate non-secret .keyinfo sidecar.
- [x] Added encrypted backups and copy-based rekeying; conversion and rekey do not alter the original database.
- [x] Added detached audit/custody checkpoints and validation of checkpoint prefixes against current chains.
- [x] Required encryption and operator authentication in the hardened container profile.
- [x] Added automated tests for account bootstrap, denied role actions, login lockout, malformed/tampered anchors, encrypted conversion, backups, and rekeying.
- [ ] Final 1.5.0 CI run and recovery/key-restoration checks pending.

## Deployment and security boundary

UNISON remains a local CLI with no HTTP server. Local identities and role permissions are checked by the application; they do not protect against a person who controls the database file, service account, or host. SQLCipher is optional in the compatibility profile and required in the secured container profile. Detached hash checkpoints only provide a separate trust boundary when copied to separately administered immutable storage. They are not digital signatures or remote timestamps. The application is still not a certified forensic acquisition or legally validated chain-of-custody system.
