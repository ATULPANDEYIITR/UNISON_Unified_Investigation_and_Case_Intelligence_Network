# Development progress

## Baseline and access

- Repository: `ATULPANDEYIITR/UNISON_Unified_Investigation_and_Case_Intelligence_Network`.
- Default branch: `main`.
- Baseline commit: `c877a80355b461b943e115a99891a7744b472f56`.
- Repository permissions confirmed: admin and push.
- Original state preserved on both branch and annotated tag: `backup-before-agent`.
- The backup branch and tag both point to the original baseline commit.
- The original starter contained only a print-only Python file, a print-only C++ file, CMake configuration, README, and gitignore. No tests, package metadata, CI, or application documentation existed.

## Implementation completed

- [x] Added SQLite case, subject, relationship, event, note, evidence, custody, and audit services.
- [x] Added SHA-256 evidence registration and integrity verification without copying or modifying evidence source files.
- [x] Added Python CLI commands for case management, subject relationships, timelines, evidence, custody, audit, JSON export, and database backup.
- [x] Added parameterized SQL, foreign-key enforcement, timestamp and field validation, and append-only audit/custody triggers.
- [x] Added rejection of symbolic-link database paths and restrictive file permissions where supported.
- [x] Added SQLite online backups with a consistency snapshot, `PRAGMA integrity_check`, SHA-256 digest output, and destination no-overwrite protection.
- [x] Improved evidence verification so inaccessible files and operating-system read errors are reported as failed verification results.
- [x] Added 15 Python unit and CLI tests, including backup, no-overwrite, same-database, and symlink database cases.
- [x] Retained the C++17 companion and added 2 CTest smoke tests.
- [x] Added CI for Python 3.11, 3.12, and 3.13, Ruff lint, Python tests, compilation, and C++ build checks.
- [x] Added guarded release automation. It only publishes after successful CI on a pushed `main` commit and checks that package, Python, and CMake versions agree.
- [x] Added README, SECURITY, PLAN, PROGRESS, CHANGELOG, and `.env.example` documentation.

## Verification

- [x] Initial local reconstruction passed 12 Python tests, CMake configure/build, 2 CTest checks, package build/install, CLI smoke test, and secret-pattern scan.
- [x] Latest application CI run **51084753493** passed on commit `aa77e1ffd705de71b8d855405f928637de28b6c3`.
- [x] Python 3.11, 3.12, and 3.13 each passed package installation, Ruff, all 15 Python tests, and compileall.
- [x] C++17 job passed CMake configure, build, and both CTest checks.
- [x] Final main-branch CI run **51085430318** passed on commit `00571a67e68dfa670f5d7d8fe2e543bede1ef72d`, including the README quick-start smoke job.
- [x] README smoke job passed end-to-end: install, case creation, subject linking, timeline, note, evidence registration and verification, custody, audit, JSON export, SQLite backup, and no-overwrite check.
- [x] Release workflow run **51084867032** completed successfully.
- [x] Release workflow checked out the exact CI-tested commit, validated all three version declarations, created/verified the baseline tag, and published the version tag and GitHub release.
- [x] A clean GitHub Actions checkout of the exact remote commit was used for installation, lint, tests, Python compilation, native build, and native tests.
- [x] The secret-pattern scan found no credential patterns in the original implementation review.
- [ ] A separate interactive `git clone` from this container was not possible because this environment could not resolve `github.com`. The GitHub Actions clean checkout and all install/build/test steps passed. This is an environment limitation, not a failing CI check.

## Published commits and release

- Planning: `697cd46275cb1319b60b11eb899969b340f5e2d7`.
- Core case/evidence engine: `a9a09e81168869cbba16f0b33167039cccff20b2`.
- Database session correction: `95b5d50b832eb36b53715e3924f2fae9a9fc3d81`.
- Documentation and security: `0b049f39a28736a5f63143c8b376f6b83d1dc4e6`.
- CI lint corrections: `2380284aeb4ae7e32a1df435145e3d89a4002528` and `e9eb9057694106fc1fa1f17dfdc8f6c09a5924a0`.
- Final v1.1.0 code and release automation: `aa77e1ffd705de71b8d855405f928637de28b6c3`.
- Backup branch: `backup-before-agent`.
- Backup tag: `backup-before-agent`, verified target `c877a80355b461b943e115a99891a7744b472f56`.
- Version tag: `v1.1.0`, verified target `aa77e1ffd705de71b8d855405f928637de28b6c3`.
- GitHub release: https://github.com/ATULPANDEYIITR/UNISON_Unified_Investigation_and_Case_Intelligence_Network/releases/tag/v1.1.0

## Deployment and operational boundary

UNISON 1.1.0 is a local-first CLI application. It has no web server or hosted endpoint, so there is no live application URL. No paid service, external API, repository visibility change, or license change was introduced.

This version is suitable for software evaluation and controlled demonstrations with synthetic or non-sensitive data. It does not provide authenticated users, role-based access control, database encryption, immutable external audit storage, certified forensic acquisition, or legally validated chain of custody. Before handling real or regulated investigation records, those controls require an approved design, implementation, and independent review.


## 1.2.0 audit and custody integrity hardening

- [x] Added one SHA-256 hash chain for audit entries and a separate hash chain for each evidence item's custody entries.
- [x] Added predecessor-link triggers to reject chain inserts that do not extend the current chain head.
- [x] Retained append-only update/delete triggers for audit and custody records.
- [x] Added schema v1-to-v2 migration that backfills existing rows in original insertion order without discarding case history.
- [x] Added `unison integrity` to verify both hash-chain families and identify the first invalid row.
- [x] Changed audit/custody list and export ordering to match recorded insertion order.
- [x] Updated case export schema version to 2 and documented the migration and hash-chain limits.
- [x] Added five additional Python tests for valid chains, tamper detection, migration preservation, and invalid predecessor rejection, plus a CLI integrity test.
- [ ] Verify CI across Python 3.11, 3.12, 3.13, C++ and README smoke test.
- [ ] Verify automated `v1.2.0` release and baseline backup tag workflow after successful CI.

## Hash-chain security boundary

The hashes make edits, removals, and reordering detectable while a trusted prior chain is retained. They do not prevent a person with unrestricted access from rewriting the whole local database and recomputing hashes. Independent tamper evidence requires external anchoring of chain heads in separately controlled storage. UNISON still does not authenticate operators or certify a legal chain of custody.
