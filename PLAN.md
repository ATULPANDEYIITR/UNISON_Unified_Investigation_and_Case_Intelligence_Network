# UNISON implementation plan

## Project purpose

Provide a local-first application for structuring investigation cases, recording related subjects and events, registering evidence by cryptographic hash, maintaining a custody history, and exporting portable case records.

## Definition of done

- [x] Preserve the original repository state on a backup branch and annotated tag.
- [x] Provide a documented, reproducible Python installation and CLI entry point.
- [x] Store cases, subjects, relationships, timeline events, notes, evidence metadata, custody records, and audit records in SQLite.
- [x] Validate identifiers, enumerated values, free-text size, and timezone-aware timestamps.
- [x] Use parameterized SQL, foreign keys, and restrictive local database permissions where supported.
- [x] Reject symbolic-link database paths.
- [x] Register evidence with SHA-256 and byte size without modifying or copying source files.
- [x] Verify evidence source integrity and report missing, changed, or inaccessible files.
- [x] Make custody and audit records append-only through SQLite triggers.
- [x] Export a complete case record as JSON.
- [x] Create consistent SQLite online backups with no-overwrite protection, SHA-256 output, and a database integrity check.
- [x] Add automated unit and CLI tests.
- [x] Add CI for Python linting, tests, compilation, and C++ build checks.
- [x] Document architecture, configuration, safe use, limitations, troubleshooting, and backup handling.
- [x] Automate baseline backup tagging and semantic-version release publication after successful main-branch CI.
- [x] Verify the clean remote checkout, package installation, test suite, and native build through GitHub Actions.
- [x] Run an end-to-end README quick-start smoke test using temporary synthetic case and evidence data.
- [x] Verify all 15 Python tests pass on Python 3.11, 3.12, and 3.13, and both CTest checks pass.
- [x] Create and verify the `backup-before-agent` annotated tag against the original baseline commit.
- [x] Publish and verify the `v1.1.0` tag and GitHub release against the CI-tested commit.
- [ ] Pass the new hash-chain and schema migration tests across the CI matrix.
- [ ] Publish and verify the `v1.2.0` release against the new CI-tested commit.
- [ ] Perform a separate interactive clone inside the current container. DNS resolution for `github.com` is unavailable; the equivalent clean GitHub Actions checkout and installation/build/test run passed.

## Prioritized milestones

1. **Baseline and preservation:** completed. Original commit preserved on backup branch and tag.
2. **Core records:** completed. Case, subject, relationship, timeline, and note services implemented.
3. **Evidence integrity:** completed. Hash registration, verification, and custody recording implemented.
4. **Operational interface:** completed. CLI, JSON export, SQLite backup, validation, and local file protections implemented.
5. **Quality gates:** completed. Unit tests, lint, Python matrix, and C++ build/test CI pass.
6. **Documentation and release:** completed. Setup/security guidance published; `backup-before-agent` and `v1.1.0` tags and GitHub release verified.

## Decisions and boundaries

- The repository did not specify a framework or integrations. A Python standard-library CLI with SQLite was selected to keep the application portable and dependency-light.
- The existing C++ target is retained as a small native build companion. The supported data-management interface is Python; the C++ target does not duplicate or mutate case records.
- Evidence files are referenced in place and never changed by UNISON. SHA-256 verification detects file changes but is not a forensic acquisition process or legal certification.
- The current release is a single-operator local application. Authentication, multi-user access control, database encryption, hosting, and external system integrations are out of scope until requirements and deployment controls are defined.
- No paid service, external API, repository visibility change, or license change is introduced.
