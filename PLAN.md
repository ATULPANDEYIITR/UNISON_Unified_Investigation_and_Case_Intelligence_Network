# UNISON implementation plan

## Project purpose

Provide a local-first application for structuring investigation cases, recording related subjects and events, registering evidence by cryptographic hash, maintaining an append-only custody history, and exporting a portable case record.

## Definition of done

- [x] Preserve the starting repository state before implementation.
- [x] Provide a documented, reproducible Python installation and CLI entry point.
- [x] Store cases, subjects, relationships, timeline events, notes, evidence metadata, custody records, and audit records in SQLite.
- [x] Validate identifiers, enumerated values, free-text size, and timezone-aware timestamps.
- [x] Use parameterized SQL, foreign keys, and restrictive local database permissions where supported.
- [x] Register evidence with SHA-256 and byte size without modifying or copying source files.
- [x] Verify evidence source integrity and report missing or changed files.
- [x] Make custody and audit records append-only through database triggers.
- [x] Export a complete case record as JSON.
- [x] Create consistent SQLite online backups with no-overwrite protection and a database integrity check.
- [x] Reject symbolic-link database paths and create local database files with restrictive permissions where supported.
- [x] Add automated unit and CLI tests.
- [x] Add CI for Python linting, tests, compilation, and C++ build checks.
- [x] Document architecture, configuration, safe use, limitations, and troubleshooting.
- [x] Automate baseline backup tagging and semantic-version release publication after successful main-branch CI.
- [x] Confirm the latest remote CI workflow passes after publishing changes.
- [ ] Perform a separate manual clone and README-only installation check. GitHub Actions performed a clean checkout and passed install/build/test; a direct container clone is blocked by DNS resolution for github.com.
- [ ] Confirm the CI-driven creation of `backup-before-agent` and `v1.1.0` tags and the corresponding GitHub release.

## Prioritized milestones

1. **Baseline and preservation:** inspect the starter repository and preserve its initial commit.
2. **Core records:** implement case, subject, relationship, timeline, and note services.
3. **Evidence integrity:** add evidence registration, hashing, custody history, and integrity verification.
4. **Operational interface:** provide the CLI, JSON export, validation, and local data protections.
5. **Quality gates:** add automated tests, native build checks, and GitHub Actions CI.
6. **Documentation and release:** publish setup/security guidance, verify CI, then create release tags when tag-writing capability is available.

## Decisions and boundaries

- The repository did not specify a framework or integrations. A Python standard-library CLI with SQLite was selected to keep the application portable and dependency-light.
- The existing C++ target is retained as a small native build companion. The supported data-management interface is Python; the C++ target does not duplicate or mutate case records.
- Evidence files are referenced in place and never changed by UNISON. SHA-256 verification detects file changes but is not a forensic acquisition process or legal certification.
- The current release is a single-operator local application. Authentication, multi-user access control, encryption, hosting, and external system integrations are out of scope until requirements and deployment controls are defined.
- No paid service, external API, repository visibility change, or license change is introduced.
