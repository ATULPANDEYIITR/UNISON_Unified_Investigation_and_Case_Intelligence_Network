# UNISON: Unified Investigation and Case Intelligence Network

UNISON is a local-first case-recording and evidence-integrity toolkit. It helps operators organize investigation cases, describe connected subjects, maintain event timelines, register evidence files using SHA-256, record custody events, and export case records as JSON. It includes local operator accounts, application-layer role permissions, optional SQLCipher database encryption, and detached audit-chain checkpoints.

> **Operational boundary:** this release remains a local CLI application. It supports named local operator accounts, not remote identity federation or network sessions. It is intended for development, evaluation, and controlled demonstrations with synthetic or non-sensitive data. It is not a certified forensic acquisition tool, a legally validated chain-of-custody system, or an independently reviewed production investigation platform. Read [SECURITY.md](SECURITY.md) before entering real case data.

## Features

- Case register with unique case numbers, status, priority, and descriptions.
- Subject register for people, organizations, assets, vehicles, locations, accounts, and other entities.
- Explicit relationships between subjects, optionally linked to evidence in the same case.
- Timezone-aware case event timeline and append-only case notes.
- Evidence registration that records the resolved source path, byte size, acquisition metadata, and SHA-256 digest. Source files are not copied or modified.
- Custody history for acquisition, access, transfer, sealing, unsealing, analysis, return, and destruction events.
- Integrity verification that re-hashes registered source files and reports missing, inaccessible, changed, or matching files.
- Append-only audit and custody tables enforced by SQLite triggers.
- JSON case export containing the case, subjects, relationships, events, notes, evidence, custody, and audit history.
- Local operator accounts with administrator, investigator, analyst, auditor, and viewer roles; password hashing and temporary login lockout.
- Optional SQLCipher database encryption, encrypted backups, and rekeyed database copies.
- Detached audit-chain checkpoints for storage and verification outside the database host.
- Python standard-library core runtime; SQLCipher is an optional encrypted-install dependency. A C++17 companion build target is retained.

## Requirements

- Python 3.11 or newer.
- SQLite, included with supported Python builds.
- CMake 3.20 or newer and a C++17 compiler for the optional native companion.
- Git for normal source checkout.

The core CLI has no third-party runtime dependencies. SQLCipher support is an optional extra for encrypted databases.

## Install

From the repository root for the core application:

```bash
python -m pip install .
```

Install the optional SQLCipher driver when using encrypted databases:

```bash
python -m pip install ".[encrypted]"
```

The install creates the `unison` command. Without installing, use `python -m unison` from the repository root.

Initialize the local database:

```bash
unison init
```

By default the database is stored at `~/.local/share/unison/unison.sqlite3`. The parent directory is created with owner-only permissions where the operating system supports them, and the database file is restricted to owner read/write permissions where supported.

## Secured local setup

For an encrypted local deployment, install the SQLCipher extra and initialize the database before adding case data. Install with the optional encrypted extra, then run `unison crypto init` and `unison auth bootstrap --admin-username admin`. The database passphrase and first administrator password are prompted without echo. Do not put either secret in command arguments, source files, README examples, or committed .env files.

The first administrator bootstrap is allowed only while the users table is empty. After bootstrap, every application command requires an authenticated username and password. For example, use `unison --username admin auth add-user analyst01 --role analyst` and then run reporting commands as that analyst.

Convert an existing plaintext database by creating a separate encrypted copy with `unison --db ./plain.sqlite3 crypto encrypt --output ./encrypted.sqlite3`. Unlock and verify the encrypted copy using its new passphrase and matching .keyinfo file. After verification, change UNISON_DB_PATH to the encrypted copy. Keep the plaintext source protected until the encrypted copy and a backup have been restored and verified. Do not enable UNISON_REQUIRE_ENCRYPTION=1 until conversion is complete.

Rekeying creates a new encrypted copy, for example `unison --username admin crypto rekey --output ./unison-rekeyed.sqlite3`. It does not replace the active database. Switch to the new database only after verification.

## Quick start

The commands below also work for a local demonstration database before operator accounts are initialized. Once accounts exist, supply --username (or set UNISON_USERNAME) and authenticate for each command.

Create a case:

```bash
unison case create \
  --number UN-2026-001 \
  --title "Sample investigation" \
  --description "Synthetic demonstration record" \
  --priority normal
```

List, filter, search, and page through cases:

```bash
unison case list
unison case list --status open --priority high --query "sample" --limit 50 --offset 0
unison case show UN-2026-001
```

The case search checks the case number, title, and description. Pagination is bounded to
1–500 records per request; use `--offset` to retrieve subsequent pages.

Add subjects and connect them:

```bash
unison subject add UN-2026-001 --kind person --name "Subject A"
unison subject add UN-2026-001 --kind organization --name "Organization B"
unison subject list UN-2026-001
```

Use the IDs returned by the two `subject add` commands to create a relationship:

```bash
unison subject link UN-2026-001 SOURCE_SUBJECT_ID TARGET_SUBJECT_ID \
  --relationship "associated with"
```

Add and read timeline entries, then append notes:

```bash
unison event add UN-2026-001 \
  --type observation \
  --description "A synthetic event was recorded" \
  --occurred-at "2026-12-22T10:30:00+05:30" \
  --location "Example location"

unison event list UN-2026-001 --type observation --limit 100 --offset 0
unison note add UN-2026-001 --body "Follow-up required for the demonstration record."
```

Timeline results are ordered by occurrence time, with stable insertion ordering for equal timestamps.

Register an existing file as evidence:

```bash
unison evidence add UN-2026-001 \
  --label "Sample document" \
  --source ./sample-evidence.txt \
  --acquired-by "local-operator" \
  --notes "Synthetic test file"
```

UNISON reads the file to calculate its SHA-256 digest and size. It does not copy, move, rename, or edit the file. Keep the original file in a separately protected location and maintain your own approved acquisition procedure.

Append a custody event and verify registered evidence:

```bash
unison evidence custody EVIDENCE_ID --action transferred --notes "Recorded handoff"
unison evidence custody-list EVIDENCE_ID
unison evidence verify UN-2026-001
unison integrity
```

The integrity command verifies the global audit hash chain and each evidence item's separate custody chain. A broken chain returns exit code `2` and identifies the first invalid record. Hash chains make unauthorized edits detectable when the original chain is intact, but a user with unrestricted database and application access could rewrite the entire local database and recompute its hashes. External hash anchoring and protected storage are required for stronger independent assurance.

A failed verification returns exit code `2`. A missing or inaccessible source file is reported as a failed check.

Export a case:

```bash
unison export UN-2026-001 --output ./case-exports/UN-2026-001.json
```

Exports contain case details, notes, names, relationships, audit records, source paths, evidence hashes, and custody history. Treat them as sensitive records. The output command refuses to overwrite an existing file and requests owner-only permissions where supported.

Create a consistent SQLite snapshot for backup:

```bash
unison backup --output ./backups/unison-2026-12-22.sqlite3
```

The backup command uses SQLite's online backup API, checks the resulting database with `PRAGMA integrity_check`, calculates a SHA-256 digest, and refuses to overwrite an existing destination. For SQLCipher databases, the backup is encrypted with the active database key and the matching .keyinfo metadata sidecar is copied beside it. Keep both files together as one recovery set. This command does not back up external evidence source files referenced by case records.

Operational diagnostics and summary reports:

```bash
unison doctor
unison report
unison report UN-2026-001
```

`doctor` checks SQLite consistency, schema compatibility, foreign-key enforcement and
consistency, POSIX database permissions where available, and audit/custody hash chains.
It does not re-hash external evidence files; use `unison evidence verify` for that separate
operation. The command returns exit code 2 when a health check fails. Use
`unison doctor --quiet` for container health probes.

`report` provides aggregate counts, case status and priority distributions, subject-kind
counts, and recent audit activity. Per-case reports include record counts and subject
breakdowns. Reports deliberately omit note bodies and evidence contents.

## Operator accounts and permissions

Local roles are administrator, investigator, analyst, auditor, and viewer. Administrators manage accounts with the auth add-user, list-users, set-role, disable-user, and enable-user commands. The auth password command changes the authenticated operator's password. Five consecutive failures lock an account for 15 minutes. The last active administrator cannot be disabled or demoted.

These permissions are enforced by the CLI/application layer. A person who can directly read or alter the database file, run arbitrary code under the service account, or control the host can bypass the CLI. Use separate operating-system accounts and restricted storage.

## Encryption and key recovery

SQLCipher is optional for ordinary local use. Encrypted databases are created with crypto init or copied with crypto encrypt. The application derives a 32-byte database key from the passphrase using scrypt and a random 16-byte salt. It stores KDF parameters and salt in a separate .keyinfo sidecar; it does not store the passphrase or derived key in that file.

Back up the encrypted database and its matching .keyinfo sidecar together. The salt file is not a secret, but it is required to derive the same key. Loss of the passphrase makes the database unrecoverable. Keep the passphrase in a separate approved secrets store. Rekeying creates a new encrypted copy, not an in-place replacement.

Set UNISON_REQUIRE_ENCRYPTION=1 to reject plaintext databases. Set UNISON_REQUIRE_AUTH=1 to prevent normal operation until an administrator is bootstrapped. The hardened container profile sets both flags.

## Detached audit checkpoints

Create a compact checkpoint with anchor create and copy it to storage administered separately from the database host and administrator account. Use anchor verify to check it against the current database. The manifest contains database identity, audit-chain head/count, and per-evidence custody-chain heads/counts, but no note bodies or evidence contents. Verification confirms that the saved checkpoint remains a valid prefix of the current chains and permits later appends. A checkpoint left beside the database is not independent protection. Store it in separately administered immutable or write-once storage. This implementation does not digitally sign checkpoints or provide remote timestamping.

For all commands and options:

```bash
unison --help
unison case --help
unison evidence --help
```

## Configuration

The CLI accepts global `--db` and `--actor` options before the command. Equivalent environment variables are available:

| Variable | Purpose | Default |
|---|---|---|
| `UNISON_DB_PATH` | SQLite database location | `~/.local/share/unison/unison.sqlite3` |
| `UNISON_ACTOR` | Legacy operator label before account bootstrap | Current operating-system account name |
| `UNISON_USERNAME` | Authenticated local account | Prompt/explicit --username |
| `UNISON_DB_PASSPHRASE` | SQLCipher database passphrase | Hidden terminal prompt |
| `UNISON_AUTH_PASSWORD` | Operator account password | Hidden terminal prompt |
| `UNISON_REQUIRE_AUTH` | Require initialized operator account | Disabled |
| `UNISON_REQUIRE_ENCRYPTION` | Reject plaintext database files | Disabled |

Copy `.env.example` as a reference when configuring a local shell. UNISON does not load `.env` files automatically. Never commit real credentials or case data.

Examples:

```bash
UNISON_DB_PATH="./private/unison.sqlite3" UNISON_ACTOR="analyst-01" unison init
unison --db ./private/unison.sqlite3 --actor analyst-01 case list
```

The `--actor` setting is a legacy label used only before operator accounts are initialized. After bootstrap, audit actors are taken from the authenticated account. Never store credentials in committed .env files, shell history, container images, or command arguments.

## Architecture

```text
CLI (unison.cli)
    |
    v
CaseStore service (unison.store)
    |
    v
SQLite database
    |-- cases
    |-- subjects and relationships
    |-- case_events and case_notes
    |-- evidence and custody_entries
    `-- audit_log
```

- `unison/cli.py` defines the command interface and JSON output.
- `unison/store.py` owns validation, SQLite persistence, hashing, integrity checks, export, and audit writes.
- SQLite foreign keys and database triggers protect record relationships, including same-case subject and evidence constraints. SQL statements use bound parameters.
- Custody and audit records have update/delete triggers to prevent routine mutation through SQL clients.
- Timestamps are stored in UTC ISO 8601 form. Supplied timestamps must include a timezone.
- `main.py` is a compatibility launcher for the Python CLI.
- `main.cpp` and `CMakeLists.txt` retain a small native companion target. The Python CLI is the supported data-management interface.

## Security and data handling

Read [SECURITY.md](SECURITY.md) before use. Key points:

- The release remains local-first and has no network service. Local account authentication and role permissions are available in 1.5.0, but are enforced at the CLI/application layer, not against direct database or host access.
- SQLCipher encryption is optional in the compatibility profile; use encrypted mode and UNISON_REQUIRE_ENCRYPTION=1 for secured deployment.
- The database stores absolute evidence source paths. Exports can disclose those paths and other sensitive case context.
- Evidence hashes demonstrate whether a file matches the bytes observed during registration. They do not prove where a file came from, who acquired it, whether acquisition was lawful, or whether the acquisition process was forensically sound.
- A person with direct database or filesystem access can bypass application controls. Append-only triggers are an integrity aid, not tamper-proof storage.
- Do not use the current release as the only record system for a real investigation or regulated evidentiary process.

A controlled production deployment would need an approved threat model, authenticated identity, authorization, encryption and key management, protected backups, monitored access, independent security review, retention controls, and legal/records-management approval.

## Testing and quality checks

Run the Python test suite:

```bash
python -m unittest discover -s tests -v
python -m compileall -q unison tests
```

Run the optional native build and smoke tests:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

CI runs Python tests and lint checks on Python 3.11, 3.12, and 3.13, plus the C++17 CMake build and CTest smoke tests.

## Deployment

UNISON 1.5.0 remains a local CLI application with no server process or hosted endpoint. Use the encrypted and authenticated Compose profile for controlled container deployment. Do not expose the SQLite file over a network share. Keep the SQLCipher passphrase, operator passwords, database, key metadata, backups, and detached anchors under separate access controls. No HTTP listener or paid service is required.

### Container deployment

The optional OCI container runs the existing CLI; it does not start a network server and
does not publish a port. Data is stored in a Docker-managed persistent volume.

Build and initialize:

```bash
docker compose build
docker compose run --rm unison crypto init
docker compose run --rm unison auth bootstrap --admin-username admin
docker compose run --rm unison --username admin doctor
docker compose run --rm unison --username admin report
```

Run normal application commands through the same service:

```bash
docker compose run --rm unison --username admin case list
docker compose run --rm unison --username admin case create --number UN-2026-002 --title "Synthetic container test"
docker compose run --rm unison --username admin backup --output /data/unison-backup.sqlite3
```

The container uses a non-root user, a read-only root filesystem, a writable data volume,
dropped Linux capabilities, and `no-new-privileges`. It requires SQLCipher and authenticated
operator accounts. Supply UNISON_DB_PASSPHRASE and UNISON_AUTH_PASSWORD through an approved
host secret manager or use the interactive prompts. Set UNISON_USERNAME or pass --username.
It intentionally publishes no network port. The named volume persists across one-shot
commands and container rebuilds.

Inspect the configured volume name with `docker volume ls`. Back up the volume using
your organization's approved Docker-volume backup process, and separately protect the
external evidence files referenced by database paths. A database backup does not include
those source files.

### Troubleshooting

**`unison: command not found`**

Install the package with `python -m pip install .`, or run `python -m unison` from the repository root.

**`Case number already exists`**

Case numbers are unique without regard to letter case. Choose a new case number or inspect the existing case with `unison case list`.

**Evidence verification reports `source_missing`**

The registered source path no longer exists or is not a file. Restore the original file to its recorded location only through your approved handling process; otherwise preserve the failed verification result and register a new source only as a separately documented event.

**Evidence verification reports `digest_or_size_mismatch`**

The file bytes or size differ from the registration baseline. Do not overwrite the original record. Preserve the current result and investigate the discrepancy.

**Permission denied for the database**

Use a directory owned by the current operating-system account. Do not solve this by making case databases world-readable or world-writable.

**CMake is unavailable**

The native companion is optional. Python installation and tests do not require CMake or a C++ compiler.

## Project records

- [PLAN.md](PLAN.md): milestones and definition of done.
- [PROGRESS.md](PROGRESS.md): implementation and verification status.
- [CHANGELOG.md](CHANGELOG.md): release history.
