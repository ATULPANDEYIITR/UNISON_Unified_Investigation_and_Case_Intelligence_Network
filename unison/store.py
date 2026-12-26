"""SQLite-backed case, subject, event, evidence, and audit services.

UNISON records evidence metadata and hashes. It never copies or modifies source
files. The SQLite database is intended for a single trusted local operator.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .crypto import (
    EncryptionError,
    copy_key_info,
    create_encrypted_database,
    encrypt_database_copy,
    key_info_path,
    load_database_key,
    open_encrypted_database,
)

CASE_STATUSES = ("open", "in_progress", "closed", "archived")
PRIORITIES = ("low", "normal", "high", "critical")
SUBJECT_KINDS = ("person", "organization", "asset", "vehicle", "location", "account", "other")
CUSTODY_ACTIONS = ("acquired", "accessed", "transferred", "sealed", "unsealed", "analyzed", "returned", "destroyed")
CASE_NUMBER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
USER_ROLES = ("administrator", "investigator", "analyst", "auditor", "viewer")
PASSWORD_ITERATIONS = 600_000
LOGIN_FAILURE_LIMIT = 5
LOGIN_LOCK_MINUTES = 15

ROLE_PERMISSIONS = {
    "administrator": frozenset({
        "case.create", "case.read", "case.update",
        "subjects.read", "subjects.write", "events.read", "events.write",
        "notes.write", "evidence.read", "evidence.register", "evidence.custody",
        "evidence.verify", "audit.read", "integrity.read", "report.read",
        "case.export", "backup.create", "users.manage", "system.health",
        "anchor.create", "anchor.verify", "database.rekey",
    }),
    "investigator": frozenset({
        "case.create", "case.read", "case.update",
        "subjects.read", "subjects.write", "events.read", "events.write",
        "notes.write", "evidence.read", "evidence.register", "evidence.custody",
        "evidence.verify", "audit.read", "integrity.read", "report.read",
        "case.export", "backup.create", "system.health", "anchor.create",
        "anchor.verify",
    }),
    "analyst": frozenset({
        "case.read", "subjects.read", "events.read", "evidence.read",
        "evidence.verify", "report.read", "case.export", "system.health",
    }),
    "auditor": frozenset({
        "case.read", "subjects.read", "events.read", "evidence.read",
        "audit.read", "integrity.read", "report.read", "case.export",
        "backup.create", "system.health", "anchor.verify",
    }),
    "viewer": frozenset({
        "case.read", "subjects.read", "events.read", "evidence.read",
        "report.read", "system.health",
    }),
}


class UNISONError(Exception):
    """Base class for expected application errors."""


class ValidationError(UNISONError):
    """Raised when user-provided data fails validation."""


class NotFoundError(UNISONError):
    """Raised when a requested record does not exist."""


class AuthenticationError(UNISONError):
    """Raised when operator credentials are invalid or an account is unavailable."""


class AuthorizationError(UNISONError):
    """Raised when an authenticated operator lacks the required permission."""


def _password_hash(password: str) -> str:
    if not isinstance(password, str) or not 12 <= len(password) <= 1024 or "\x00" in password:
        raise ValidationError("Password must contain 12–1024 characters and no NUL characters.")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS, dklen=32)
    return "pbkdf2_sha256$%s$%s$%s" % (PASSWORD_ITERATIONS, salt.hex(), digest.hex())


def _password_matches(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations_text, salt_text, digest_text = encoded.split("$", 3)
        iterations = int(iterations_text)
        if algorithm != "pbkdf2_sha256" or not 200_000 <= iterations <= 2_000_000:
            return False
        salt, expected = bytes.fromhex(salt_text), bytes.fromhex(digest_text)
        if len(salt) != 16 or len(expected) != 32:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
        return secrets.compare_digest(actual, expected)
    except (ValueError, TypeError, AttributeError):
        return False


def _validate_username(username: str) -> str:
    cleaned = validate_text(username, "Username", required=True, maximum=32)
    if not USERNAME_RE.fullmatch(cleaned):
        raise ValidationError("Username must be 3–32 characters using letters, digits, dot, underscore, or hyphen.")
    return cleaned


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_timestamp(value: str | None) -> str:
    if value is None or value == "":
        return utc_now()
    if not isinstance(value, str) or len(value) > 64:
        raise ValidationError("Timestamp must be an ISO 8601 string with a timezone.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValidationError("Timestamp must be a valid ISO 8601 value.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValidationError("Timestamp must include a timezone, such as Z or +05:30.")
    return parsed.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_text(value: str, field: str, *, required: bool = False, maximum: int = 4000) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be text.")
    cleaned = value.strip()
    if required and not cleaned:
        raise ValidationError(f"{field} is required.")
    if len(cleaned) > maximum:
        raise ValidationError(f"{field} must be {maximum} characters or fewer.")
    if "\x00" in cleaned:
        raise ValidationError(f"{field} cannot contain NUL characters.")
    return cleaned


def _new_id() -> str:
    return str(uuid.uuid4())


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class CaseStore:
    """Application service backed by a local SQLite database."""

    def __init__(
        self,
        database: str | os.PathLike[str],
        *,
        encryption_passphrase: str | None = None,
    ):
        raw = os.fspath(database)
        self._memory = raw == ":memory:"
        self.database_path: Path | None = None
        self._encrypted = False
        self._database_key: bytes | None = None
        self._key_info: dict[str, Any] | None = None
        if self._memory:
            self.database = f"file:unison-{uuid.uuid4().hex}?mode=memory&cache=shared"
            self._memory_keeper = sqlite3.connect(self.database, uri=True)
        else:
            self.database_path = Path(raw).expanduser()
            self.database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.database = str(self.database_path)
            if self.database_path.is_symlink():
                raise ValidationError("Database path cannot be a symbolic link.")
            if self.database_path.exists() and not self.database_path.is_file():
                raise ValidationError("Database path must be a regular file.")

            metadata_path = key_info_path(self.database_path)
            if metadata_path.is_symlink():
                raise ValidationError("Database encryption metadata cannot be a symbolic link.")
            self._encrypted = metadata_path.exists()
            if self._encrypted:
                if encryption_passphrase is None:
                    raise ValidationError(
                        "This database is encrypted. Set UNISON_DB_PASSPHRASE or provide the database passphrase."
                    )
                try:
                    self._database_key, self._key_info = load_database_key(self.database_path, encryption_passphrase)
                except EncryptionError as exc:
                    raise ValidationError(str(exc)) from exc
            elif os.environ.get("UNISON_REQUIRE_ENCRYPTION", "").lower() in {"1", "true", "yes"}:
                raise ValidationError("Encrypted database required; initialize with the crypto init command.")

            if not self.database_path.exists():
                flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                try:
                    descriptor = os.open(self.database_path, flags, 0o600)
                except FileExistsError:
                    descriptor = None
                if descriptor is not None:
                    os.close(descriptor)
            if self.database_path.is_symlink() or not self.database_path.is_file():
                raise ValidationError("Database path must be a regular, non-symlink file.")
            try:
                os.chmod(self.database_path, 0o600)
            except OSError:
                pass
            self._memory_keeper = None
        self.initialize()

    @contextmanager
    def _session(self):
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _connect(self) -> sqlite3.Connection:
        if self._encrypted:
            if self._database_key is None:
                raise ValidationError("Encrypted database key is unavailable.")
            try:
                connection = open_encrypted_database(self.database, self._database_key)
            except EncryptionError as exc:
                raise ValidationError(str(exc)) from exc
        else:
            connection = sqlite3.connect(self.database, timeout=10.0, uri=self._memory)
            connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        if not self._memory:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
        return connection

    def initialize(self) -> None:
        schema = """
        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            case_number TEXT NOT NULL UNIQUE COLLATE NOCASE,
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL CHECK(status IN ('open','in_progress','closed','archived')),
            priority TEXT NOT NULL CHECK(priority IN ('low','normal','high','critical')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS subjects (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            kind TEXT NOT NULL CHECK(kind IN ('person','organization','asset','vehicle','location','account','other')),
            name TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_subjects_case ON subjects(case_id);
        CREATE TABLE IF NOT EXISTS evidence (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            label TEXT NOT NULL,
            source_path TEXT NOT NULL,
            sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
            file_size INTEGER NOT NULL CHECK(file_size >= 0),
            acquired_at TEXT NOT NULL,
            acquired_by TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
        CREATE TABLE IF NOT EXISTS relationships (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            source_subject_id TEXT NOT NULL REFERENCES subjects(id) ON DELETE RESTRICT,
            target_subject_id TEXT NOT NULL REFERENCES subjects(id) ON DELETE RESTRICT,
            relationship TEXT NOT NULL,
            evidence_id TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
            created_at TEXT NOT NULL,
            CHECK(source_subject_id <> target_subject_id)
        );
        CREATE INDEX IF NOT EXISTS idx_relationships_case ON relationships(case_id);
        CREATE TRIGGER IF NOT EXISTS relationships_same_case_insert
        BEFORE INSERT ON relationships
        WHEN
            (SELECT case_id FROM subjects WHERE id = NEW.source_subject_id) IS NOT NEW.case_id
            OR (SELECT case_id FROM subjects WHERE id = NEW.target_subject_id) IS NOT NEW.case_id
            OR (
                NEW.evidence_id IS NOT NULL
                AND (SELECT case_id FROM evidence WHERE id = NEW.evidence_id) IS NOT NEW.case_id
            )
        BEGIN
            SELECT RAISE(ABORT, 'relationship records must belong to the same case');
        END;
        CREATE TRIGGER IF NOT EXISTS relationships_same_case_update
        BEFORE UPDATE OF case_id, source_subject_id, target_subject_id, evidence_id ON relationships
        WHEN
            (SELECT case_id FROM subjects WHERE id = NEW.source_subject_id) IS NOT NEW.case_id
            OR (SELECT case_id FROM subjects WHERE id = NEW.target_subject_id) IS NOT NEW.case_id
            OR (
                NEW.evidence_id IS NOT NULL
                AND (SELECT case_id FROM evidence WHERE id = NEW.evidence_id) IS NOT NEW.case_id
            )
        BEGIN
            SELECT RAISE(ABORT, 'relationship records must belong to the same case');
        END;
        CREATE TABLE IF NOT EXISTS case_events (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            occurred_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            description TEXT NOT NULL,
            location TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_case_time ON case_events(case_id, occurred_at);
        CREATE TABLE IF NOT EXISTS case_notes (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_notes_case ON case_notes(case_id);
        CREATE TABLE IF NOT EXISTS custody_entries (
            id TEXT PRIMARY KEY,
            evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
            action TEXT NOT NULL CHECK(action IN ('acquired','accessed','transferred','sealed','unsealed','analyzed','returned','destroyed')),
            actor TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            recorded_at TEXT NOT NULL,
            previous_hash TEXT NOT NULL DEFAULT 'GENESIS',
            entry_hash TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_custody_evidence_time ON custody_entries(evidence_id, occurred_at);
        CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            case_id TEXT REFERENCES cases(id) ON DELETE RESTRICT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            details_json TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            previous_hash TEXT NOT NULL DEFAULT 'GENESIS',
            entry_hash TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_audit_case_time ON audit_log(case_id, occurred_at);
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('administrator','investigator','analyst','auditor','viewer')),
            is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0,1)),
            failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK(failed_attempts >= 0),
            locked_until TEXT NOT NULL DEFAULT '',
            last_login_at TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS system_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
        with self._session() as connection:
            connection.executescript(schema)
        self._migrate_hash_chains()
        with self._session() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO system_metadata(key,value) VALUES('database_id',?)",
                (_new_id(),),
            )
        if not self._memory:
            try:
                os.chmod(self.database, 0o600)
            except OSError:
                pass

    @staticmethod
    def _dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return dict(row) if row is not None else None

    @staticmethod
    def _chain_hash(payload: dict[str, Any]) -> str:
        return hashlib.sha256(_json(payload).encode("utf-8")).hexdigest()

    @staticmethod
    def _audit_payload(row: sqlite3.Row | dict[str, Any], previous_hash: str) -> dict[str, Any]:
        return {
            "id": row["id"],
            "case_id": row["case_id"],
            "actor": row["actor"],
            "action": row["action"],
            "entity_type": row["entity_type"],
            "entity_id": row["entity_id"],
            "details_json": row["details_json"],
            "occurred_at": row["occurred_at"],
            "previous_hash": previous_hash,
        }

    @staticmethod
    def _custody_payload(row: sqlite3.Row | dict[str, Any], previous_hash: str) -> dict[str, Any]:
        return {
            "id": row["id"],
            "evidence_id": row["evidence_id"],
            "action": row["action"],
            "actor": row["actor"],
            "occurred_at": row["occurred_at"],
            "notes": row["notes"],
            "recorded_at": row["recorded_at"],
            "previous_hash": previous_hash,
        }

    def _migrate_hash_chains(self) -> None:
        """Migrate legacy chains and advance the database to schema version 3."""
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > 3:
                raise ValidationError(
                    f"Database schema version {version} is newer than this UNISON version supports."
                )

            audit_columns = {row["name"] for row in connection.execute("PRAGMA table_info(audit_log)")}
            custody_columns = {row["name"] for row in connection.execute("PRAGMA table_info(custody_entries)")}
            changed = (
                version < 2
                or not {"previous_hash", "entry_hash"}.issubset(audit_columns)
                or not {"previous_hash", "entry_hash"}.issubset(custody_columns)
            )
            if changed:
                connection.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
                connection.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
                connection.execute("DROP TRIGGER IF EXISTS custody_no_update")
                connection.execute("DROP TRIGGER IF EXISTS custody_no_delete")
                connection.execute("DROP TRIGGER IF EXISTS audit_log_chain_link")
                connection.execute("DROP TRIGGER IF EXISTS custody_chain_link")

                if "previous_hash" not in audit_columns:
                    connection.execute("ALTER TABLE audit_log ADD COLUMN previous_hash TEXT NOT NULL DEFAULT 'GENESIS'")
                if "entry_hash" not in audit_columns:
                    connection.execute("ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''")
                if "previous_hash" not in custody_columns:
                    connection.execute("ALTER TABLE custody_entries ADD COLUMN previous_hash TEXT NOT NULL DEFAULT 'GENESIS'")
                if "entry_hash" not in custody_columns:
                    connection.execute("ALTER TABLE custody_entries ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''")

                previous = "GENESIS"
                audit_rows = connection.execute("SELECT * FROM audit_log ORDER BY rowid").fetchall()
                for row in audit_rows:
                    digest = self._chain_hash(self._audit_payload(row, previous))
                    if row["previous_hash"] != previous or row["entry_hash"] != digest:
                        connection.execute(
                            "UPDATE audit_log SET previous_hash = ?, entry_hash = ? WHERE id = ?",
                            (previous, digest, row["id"]),
                        )
                    previous = digest

                custody_previous: dict[str, str] = {}
                custody_rows = connection.execute("SELECT * FROM custody_entries ORDER BY rowid").fetchall()
                for row in custody_rows:
                    previous = custody_previous.get(row["evidence_id"], "GENESIS")
                    digest = self._chain_hash(self._custody_payload(row, previous))
                    if row["previous_hash"] != previous or row["entry_hash"] != digest:
                        connection.execute(
                            "UPDATE custody_entries SET previous_hash = ?, entry_hash = ? WHERE id = ?",
                            (previous, digest, row["id"]),
                        )
                    custody_previous[row["evidence_id"]] = digest

            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"
            )
            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"
            )
            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON custody_entries BEGIN SELECT RAISE(ABORT, 'custody history is append-only'); END"
            )
            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON custody_entries BEGIN SELECT RAISE(ABORT, 'custody history is append-only'); END"
            )
            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS audit_log_chain_link
                BEFORE INSERT ON audit_log
                WHEN NEW.previous_hash <> COALESCE(
                    (SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1), 'GENESIS'
                )
                BEGIN SELECT RAISE(ABORT, 'audit hash chain predecessor mismatch'); END
            """)
            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS custody_chain_link
                BEFORE INSERT ON custody_entries
                WHEN NEW.previous_hash <> COALESCE(
                    (SELECT entry_hash FROM custody_entries WHERE evidence_id = NEW.evidence_id ORDER BY rowid DESC LIMIT 1),
                    'GENESIS'
                )
                BEGIN SELECT RAISE(ABORT, 'custody hash chain predecessor mismatch'); END
            """)
            connection.execute("PRAGMA user_version = 3")

    @staticmethod
    def _audit(connection: sqlite3.Connection, *, case_id: str | None, actor: str,
               action: str, entity_type: str, entity_id: str, details: dict[str, Any] | None = None) -> None:
        record_id = _new_id()
        details_json = _json(details or {})
        occurred_at = utc_now()
        previous_row = connection.execute(
            "SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous_row["entry_hash"] if previous_row else "GENESIS"
        payload = {
            "id": record_id,
            "case_id": case_id,
            "actor": actor,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "details_json": details_json,
            "occurred_at": occurred_at,
            "previous_hash": previous_hash,
        }
        entry_hash = CaseStore._chain_hash(payload)
        connection.execute(
            "INSERT INTO audit_log(id,case_id,actor,action,entity_type,entity_id,details_json,occurred_at,previous_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (record_id, case_id, actor, action, entity_type, entity_id, details_json, occurred_at, previous_hash, entry_hash),
        )

    @staticmethod
    def _append_custody(connection: sqlite3.Connection, *, evidence_id: str, action: str,
                        actor: str, occurred_at: str, notes: str, recorded_at: str) -> str:
        record_id = _new_id()
        previous_row = connection.execute(
            "SELECT entry_hash FROM custody_entries WHERE evidence_id = ? ORDER BY rowid DESC LIMIT 1",
            (evidence_id,),
        ).fetchone()
        previous_hash = previous_row["entry_hash"] if previous_row else "GENESIS"
        payload = {
            "id": record_id,
            "evidence_id": evidence_id,
            "action": action,
            "actor": actor,
            "occurred_at": occurred_at,
            "notes": notes,
            "recorded_at": recorded_at,
            "previous_hash": previous_hash,
        }
        entry_hash = CaseStore._chain_hash(payload)
        connection.execute(
            "INSERT INTO custody_entries(id,evidence_id,action,actor,occurred_at,notes,recorded_at,previous_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?,?)",
            (record_id, evidence_id, action, actor, occurred_at, notes, recorded_at, previous_hash, entry_hash),
        )
        return record_id

    @staticmethod
    def _require_case(connection: sqlite3.Connection, case_ref: str) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM cases WHERE id = ? OR case_number = ?", (case_ref, case_ref)
        ).fetchone()
        if row is None:
            raise NotFoundError(f"Case not found: {case_ref}")
        return row

    def create_case(self, case_number: str, title: str, *, description: str = "",
                    priority: str = "normal", actor: str = "local-operator") -> dict[str, Any]:
        case_number = validate_text(case_number, "Case number", required=True, maximum=64)
        if not CASE_NUMBER_RE.fullmatch(case_number):
            raise ValidationError("Case number may contain letters, digits, dot, underscore, slash, and hyphen.")
        title = validate_text(title, "Title", required=True, maximum=200)
        description = validate_text(description, "Description", maximum=4000)
        actor = validate_text(actor, "Actor", required=True, maximum=120)
        if priority not in PRIORITIES:
            raise ValidationError(f"Priority must be one of: {', '.join(PRIORITIES)}.")
        now, record_id = utc_now(), _new_id()
        with self._session() as connection:
            try:
                connection.execute(
                    "INSERT INTO cases(id,case_number,title,description,status,priority,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    (record_id, case_number, title, description, "open", priority, now, now),
                )
            except sqlite3.IntegrityError as exc:
                if "case_number" in str(exc).lower():
                    raise ValidationError(f"Case number already exists: {case_number}") from exc
                raise
            self._audit(connection, case_id=record_id, actor=actor, action="case.created",
                        entity_type="case", entity_id=record_id, details={"case_number": case_number})
            row = connection.execute("SELECT * FROM cases WHERE id = ?", (record_id,)).fetchone()
        return self._dict(row) or {}

    @staticmethod
    def _validate_pagination(limit: int, offset: int) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValidationError("Limit must be an integer between 1 and 500.")
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= 1_000_000_000:
            raise ValidationError("Offset must be a non-negative integer.")

    def list_cases(
        self,
        status: str | None = None,
        *,
        priority: str | None = None,
        query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if status is not None and status not in CASE_STATUSES:
            raise ValidationError(f"Status must be one of: {', '.join(CASE_STATUSES)}.")
        if priority is not None and priority not in PRIORITIES:
            raise ValidationError(f"Priority must be one of: {', '.join(PRIORITIES)}.")
        search_term = validate_text(query, "Search query", required=True, maximum=200) if query is not None else None
        self._validate_pagination(limit, offset)

        filters: list[str] = []
        parameters: list[Any] = []
        if status is not None:
            filters.append("status = ?")
            parameters.append(status)
        if priority is not None:
            filters.append("priority = ?")
            parameters.append(priority)
        if search_term is not None:
            filters.append("instr(lower(case_number || ' ' || title || ' ' || description), lower(?)) > 0")
            parameters.append(search_term)

        where = f" WHERE {' AND '.join(filters)}" if filters else ""
        parameters.extend((limit, offset))
        with self._session() as connection:
            rows = connection.execute(
                f"SELECT * FROM cases{where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
        return [dict(row) for row in rows]

    def get_case(self, case_ref: str) -> dict[str, Any]:
        with self._session() as connection:
            row = connection.execute("SELECT * FROM cases WHERE id = ? OR case_number = ?", (case_ref, case_ref)).fetchone()
        if row is None:
            raise NotFoundError(f"Case not found: {case_ref}")
        return dict(row)

    def set_case_status(self, case_ref: str, status: str, *, actor: str = "local-operator") -> dict[str, Any]:
        if status not in CASE_STATUSES:
            raise ValidationError(f"Status must be one of: {', '.join(CASE_STATUSES)}.")
        actor = validate_text(actor, "Actor", required=True, maximum=120)
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            connection.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (status, utc_now(), case["id"]))
            self._audit(connection, case_id=case["id"], actor=actor, action="case.status_changed",
                        entity_type="case", entity_id=case["id"], details={"from": case["status"], "to": status})
            row = connection.execute("SELECT * FROM cases WHERE id = ?", (case["id"],)).fetchone()
        return dict(row)

    def add_subject(self, case_ref: str, kind: str, name: str, *, details: str = "",
                    actor: str = "local-operator") -> dict[str, Any]:
        if kind not in SUBJECT_KINDS:
            raise ValidationError(f"Subject kind must be one of: {', '.join(SUBJECT_KINDS)}.")
        name = validate_text(name, "Subject name", required=True, maximum=200)
        details = validate_text(details, "Details", maximum=4000)
        actor = validate_text(actor, "Actor", required=True, maximum=120)
        record_id, now = _new_id(), utc_now()
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            connection.execute("INSERT INTO subjects(id,case_id,kind,name,details,created_at) VALUES(?,?,?,?,?,?)",
                               (record_id, case["id"], kind, name, details, now))
            self._audit(connection, case_id=case["id"], actor=actor, action="subject.created",
                        entity_type="subject", entity_id=record_id, details={"kind": kind, "name": name})
            row = connection.execute("SELECT * FROM subjects WHERE id = ?", (record_id,)).fetchone()
        return dict(row)

    def list_subjects(self, case_ref: str) -> list[dict[str, Any]]:
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            rows = connection.execute("SELECT * FROM subjects WHERE case_id = ? ORDER BY created_at", (case["id"],)).fetchall()
        return [dict(row) for row in rows]

    def link_subjects(self, case_ref: str, source_id: str, target_id: str, relationship: str, *,
                      evidence_id: str | None = None, actor: str = "local-operator") -> dict[str, Any]:
        relationship = validate_text(relationship, "Relationship", required=True, maximum=120)
        actor = validate_text(actor, "Actor", required=True, maximum=120)
        if source_id == target_id:
            raise ValidationError("A subject cannot be linked to itself.")
        record_id, now = _new_id(), utc_now()
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            for subject_id in (source_id, target_id):
                exists = connection.execute("SELECT 1 FROM subjects WHERE id = ? AND case_id = ?", (subject_id, case["id"])).fetchone()
                if exists is None:
                    raise ValidationError(f"Subject does not belong to this case: {subject_id}")
            if evidence_id is not None:
                evidence = connection.execute("SELECT 1 FROM evidence WHERE id = ? AND case_id = ?", (evidence_id, case["id"])).fetchone()
                if evidence is None:
                    raise ValidationError("Linked evidence must belong to the same case.")
            connection.execute(
                "INSERT INTO relationships(id,case_id,source_subject_id,target_subject_id,relationship,evidence_id,created_at) VALUES(?,?,?,?,?,?,?)",
                (record_id, case["id"], source_id, target_id, relationship, evidence_id, now),
            )
            self._audit(connection, case_id=case["id"], actor=actor, action="relationship.created",
                        entity_type="relationship", entity_id=record_id,
                        details={"source": source_id, "target": target_id, "relationship": relationship})
            row = connection.execute("SELECT * FROM relationships WHERE id = ?", (record_id,)).fetchone()
        return dict(row)

    def list_relationships(self, case_ref: str) -> list[dict[str, Any]]:
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            rows = connection.execute("SELECT * FROM relationships WHERE case_id = ? ORDER BY created_at", (case["id"],)).fetchall()
        return [dict(row) for row in rows]

    def add_event(self, case_ref: str, event_type: str, description: str, *, occurred_at: str | None = None,
                  location: str = "", actor: str = "local-operator") -> dict[str, Any]:
        event_type = validate_text(event_type, "Event type", required=True, maximum=120)
        description = validate_text(description, "Description", required=True, maximum=4000)
        location = validate_text(location, "Location", maximum=300)
        actor = validate_text(actor, "Actor", required=True, maximum=120)
        timestamp, record_id, now = validate_timestamp(occurred_at), _new_id(), utc_now()
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            connection.execute("INSERT INTO case_events(id,case_id,occurred_at,event_type,description,location,created_at) VALUES(?,?,?,?,?,?,?)",
                               (record_id, case["id"], timestamp, event_type, description, location, now))
            self._audit(connection, case_id=case["id"], actor=actor, action="event.created",
                        entity_type="event", entity_id=record_id, details={"event_type": event_type})
            row = connection.execute("SELECT * FROM case_events WHERE id = ?", (record_id,)).fetchone()
        return dict(row)

    def list_events(
        self,
        case_ref: str,
        *,
        event_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if event_type is not None:
            event_type = validate_text(event_type, "Event type", required=True, maximum=120)
        self._validate_pagination(limit, offset)
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            if event_type is None:
                rows = connection.execute(
                    "SELECT * FROM case_events WHERE case_id = ? "
                    "ORDER BY occurred_at ASC, rowid ASC LIMIT ? OFFSET ?",
                    (case["id"], limit, offset),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM case_events WHERE case_id = ? AND event_type = ? "
                    "ORDER BY occurred_at ASC, rowid ASC LIMIT ? OFFSET ?",
                    (case["id"], event_type, limit, offset),
                ).fetchall()
        return [dict(row) for row in rows]

    def add_note(self, case_ref: str, body: str, *, author: str = "local-operator") -> dict[str, Any]:
        body = validate_text(body, "Note", required=True, maximum=10000)
        author = validate_text(author, "Author", required=True, maximum=120)
        record_id, now = _new_id(), utc_now()
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            connection.execute("INSERT INTO case_notes(id,case_id,author,body,created_at) VALUES(?,?,?,?,?)",
                               (record_id, case["id"], author, body, now))
            self._audit(connection, case_id=case["id"], actor=author, action="note.created",
                        entity_type="note", entity_id=record_id)
            row = connection.execute("SELECT * FROM case_notes WHERE id = ?", (record_id,)).fetchone()
        return dict(row)

    @staticmethod
    def _hash_file(path: str | os.PathLike[str]) -> tuple[str, int, str]:
        raw_path = Path(path).expanduser()
        if raw_path.is_symlink():
            raise ValidationError("Evidence source cannot be a symbolic link.")
        try:
            resolved = raw_path.resolve(strict=True)
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(resolved, flags)
        except (OSError, RuntimeError) as exc:
            raise ValidationError(f"Cannot safely open evidence source: {exc}") from exc
        digest = hashlib.sha256()
        size = 0
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise ValidationError("Evidence source must be a regular file.")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                    size += len(chunk)
        finally:
            os.close(descriptor)
        return digest.hexdigest(), size, str(resolved)

    def add_evidence(self, case_ref: str, label: str, source_path: str | os.PathLike[str], *,
                     acquired_by: str, notes: str = "", acquired_at: str | None = None,
                     actor: str | None = None) -> dict[str, Any]:
        label = validate_text(label, "Evidence label", required=True, maximum=200)
        acquired_by = validate_text(acquired_by, "Acquired by", required=True, maximum=120)
        notes = validate_text(notes, "Evidence notes", maximum=4000)
        actor = validate_text(actor or acquired_by, "Actor", required=True, maximum=120)
        timestamp, now = validate_timestamp(acquired_at), utc_now()
        digest, size, resolved_path = self._hash_file(source_path)
        record_id = _new_id()
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            connection.execute(
                "INSERT INTO evidence(id,case_id,label,source_path,sha256,file_size,acquired_at,acquired_by,notes,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (record_id, case["id"], label, resolved_path, digest, size, timestamp, acquired_by, notes, now),
            )
            self._append_custody(connection, evidence_id=record_id, action="acquired",
                                  actor=acquired_by, occurred_at=timestamp,
                                  notes="Initial registration", recorded_at=now)
            self._audit(connection, case_id=case["id"], actor=actor, action="evidence.registered",
                        entity_type="evidence", entity_id=record_id,
                        details={"sha256": digest, "file_size": size, "label": label})
            row = connection.execute("SELECT * FROM evidence WHERE id = ?", (record_id,)).fetchone()
        return dict(row)

    def list_evidence(self, case_ref: str) -> list[dict[str, Any]]:
        with self._session() as connection:
            case = self._require_case(connection, case_ref)
            rows = connection.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY acquired_at", (case["id"],)).fetchall()
        return [dict(row) for row in rows]

    def add_custody_entry(self, evidence_id: str, action: str, actor: str, *, notes: str = "",
                          occurred_at: str | None = None) -> dict[str, Any]:
        if action not in CUSTODY_ACTIONS:
            raise ValidationError(f"Custody action must be one of: {', '.join(CUSTODY_ACTIONS)}.")
        actor = validate_text(actor, "Actor", required=True, maximum=120)
        notes = validate_text(notes, "Custody notes", maximum=4000)
        timestamp, now = validate_timestamp(occurred_at), utc_now()
        with self._session() as connection:
            evidence = connection.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
            if evidence is None:
                raise NotFoundError(f"Evidence not found: {evidence_id}")
            record_id = self._append_custody(
                connection, evidence_id=evidence_id, action=action, actor=actor,
                occurred_at=timestamp, notes=notes, recorded_at=now,
            )
            self._audit(connection, case_id=evidence["case_id"], actor=actor, action="evidence.custody_recorded",
                        entity_type="evidence", entity_id=evidence_id, details={"custody_entry_id": record_id, "action": action})
            row = connection.execute("SELECT * FROM custody_entries WHERE id = ?", (record_id,)).fetchone()
        return dict(row)

    def list_custody(self, evidence_id: str) -> list[dict[str, Any]]:
        with self._session() as connection:
            exists = connection.execute("SELECT 1 FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
            if exists is None:
                raise NotFoundError(f"Evidence not found: {evidence_id}")
            rows = connection.execute("SELECT * FROM custody_entries WHERE evidence_id = ? ORDER BY rowid", (evidence_id,)).fetchall()
        return [dict(row) for row in rows]

    def verify_evidence(self, case_ref: str | None = None) -> list[dict[str, Any]]:
        with self._session() as connection:
            if case_ref:
                case = self._require_case(connection, case_ref)
                rows = connection.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY acquired_at", (case["id"],)).fetchall()
            else:
                rows = connection.execute("SELECT * FROM evidence ORDER BY acquired_at").fetchall()
        results = []
        for row in rows:
            path = Path(row["source_path"])
            if not path.exists() or not path.is_file():
                results.append({"evidence_id": row["id"], "ok": False, "reason": "source_missing", "expected_sha256": row["sha256"], "actual_sha256": None})
                continue
            try:
                actual, size, _ = self._hash_file(path)
                results.append({"evidence_id": row["id"], "ok": actual == row["sha256"] and size == row["file_size"],
                                "reason": "match" if actual == row["sha256"] and size == row["file_size"] else "digest_or_size_mismatch",
                                "expected_sha256": row["sha256"], "actual_sha256": actual, "expected_size": row["file_size"], "actual_size": size})
            except (ValidationError, OSError) as exc:
                results.append({"evidence_id": row["id"], "ok": False, "reason": "source_unreadable", "error": str(exc), "expected_sha256": row["sha256"], "actual_sha256": None})
        return results

    def backup(self, destination: str | os.PathLike[str]) -> dict[str, Any]:
        """Create a consistent SQLite snapshot without overwriting an existing file."""
        target = Path(destination).expanduser()
        metadata_target = key_info_path(target)
        if not self._memory and target.resolve(strict=False) == Path(self.database).resolve(strict=False):
            raise ValidationError("Backup destination must differ from the active database.")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if target.is_symlink() or target.exists() or metadata_target.exists() or metadata_target.is_symlink():
            raise ValidationError(f"Backup destination or encryption metadata already exists: {target}")
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(target, flags, 0o600)
        os.close(descriptor)
        try:
            with self._session() as source:
                if self._encrypted:
                    if self._database_key is None:
                        raise ValidationError("Encrypted database key is unavailable for backup.")
                    destination_connection = open_encrypted_database(target, self._database_key)
                else:
                    destination_connection = sqlite3.connect(str(target), timeout=10.0)
                try:
                    source.backup(destination_connection)
                    integrity = destination_connection.execute("PRAGMA integrity_check").fetchone()
                    if integrity is None or integrity[0] != "ok":
                        raise sqlite3.DatabaseError("Backup integrity check failed.")
                finally:
                    destination_connection.close()
            if self._encrypted:
                copy_key_info(self.database, target)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            digest, size, resolved = self._hash_file(target)
            return {
                "path": resolved,
                "file_size": size,
                "sha256": digest,
                "integrity": "ok",
                "encrypted": self._encrypted,
            }
        except Exception:
            for candidate in (target, Path(f"{target}-wal"), Path(f"{target}-shm"), metadata_target):
                try:
                    candidate.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    def create_encrypted_copy(
        self, destination: str | os.PathLike[str], new_passphrase: str
    ) -> dict[str, Any]:
        """Create an encrypted copy or rekeyed copy without modifying the active database."""
        try:
            return encrypt_database_copy(
                self.database, destination, new_passphrase, source_key=self._database_key
            )
        except EncryptionError as exc:
            raise ValidationError(str(exc)) from exc

    def verify_chains(self) -> dict[str, Any]:
        """Verify the audit chain and each evidence item's custody chain."""
        with self._session() as connection:
            audit_rows = connection.execute("SELECT * FROM audit_log ORDER BY rowid").fetchall()
            custody_rows = connection.execute("SELECT * FROM custody_entries ORDER BY rowid").fetchall()

        audit_previous = "GENESIS"
        audit_invalid = None
        for row in audit_rows:
            expected = self._chain_hash(self._audit_payload(row, audit_previous))
            if row["previous_hash"] != audit_previous or row["entry_hash"] != expected:
                audit_invalid = row["id"]
                break
            audit_previous = expected

        custody_previous: dict[str, str] = {}
        custody_invalid = None
        for row in custody_rows:
            previous = custody_previous.get(row["evidence_id"], "GENESIS")
            expected = self._chain_hash(self._custody_payload(row, previous))
            if row["previous_hash"] != previous or row["entry_hash"] != expected:
                custody_invalid = row["id"]
                break
            custody_previous[row["evidence_id"]] = expected

        audit_result = {
            "ok": audit_invalid is None,
            "entries": len(audit_rows),
            "first_invalid_id": audit_invalid,
        }
        custody_result = {
            "ok": custody_invalid is None,
            "entries": len(custody_rows),
            "first_invalid_id": custody_invalid,
            "evidence_chains": len(custody_previous),
        }
        return {
            "ok": audit_result["ok"] and custody_result["ok"],
            "audit": audit_result,
            "custody": custody_result,
        }

    def user_count(self) -> int:
        with self._session() as connection:
            return int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def has_users(self) -> bool:
        return self.user_count() > 0

    @staticmethod
    def _public_user(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "is_active": bool(row["is_active"]),
            "failed_attempts": int(row["failed_attempts"]),
            "locked_until": row["locked_until"],
            "last_login_at": row["last_login_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _require_admin_actor(connection: sqlite3.Connection, actor: str) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE AND is_active = 1",
            (actor,),
        ).fetchone()
        if row is None or row["role"] != "administrator":
            raise AuthorizationError("An active administrator account is required.")
        return row

    def bootstrap_admin(self, username: str, password: str) -> dict[str, Any]:
        """Create the first administrator exactly once."""
        username = _validate_username(username)
        encoded = _password_hash(password)
        record_id, now = _new_id(), utc_now()
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                raise AuthorizationError("Operator accounts are already initialized.")
            connection.execute(
                "INSERT INTO users(id,username,password_hash,role,is_active,created_at,updated_at) "
                "VALUES(?,?,?,'administrator',1,?,?)",
                (record_id, username, encoded, now, now),
            )
            CaseStore._audit(
                connection, case_id=None, actor=username, action="auth.admin_bootstrapped",
                entity_type="user", entity_id=record_id, details={"role": "administrator"},
            )
            row = connection.execute("SELECT * FROM users WHERE id = ?", (record_id,)).fetchone()
        return self._public_user(row)

    def authenticate_user(self, username: str, password: str) -> dict[str, Any]:
        """Verify a password, apply lockout, and audit every authentication outcome."""
        try:
            username = _validate_username(username)
        except ValidationError:
            username = str(username)[:32]
        if not isinstance(password, str) or not password or len(password) > 1024:
            raise AuthenticationError("Invalid username or password.")

        now = utc_now()
        failed = False
        locked = False
        principal: dict[str, Any] | None = None
        dummy_encoded = "pbkdf2_sha256$600000$00000000000000000000000000000000$" + ("00" * 32)
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            user = connection.execute(
                "SELECT * FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if user is None:
                _password_matches(password, dummy_encoded)
                CaseStore._audit(
                    connection, case_id=None, actor=username or "unknown",
                    action="auth.login_failed", entity_type="user", entity_id=username or "unknown",
                    details={"reason": "invalid_credentials"},
                )
                failed = True
            elif not user["is_active"]:
                _password_matches(password, user["password_hash"])
                CaseStore._audit(
                    connection, case_id=None, actor=username,
                    action="auth.login_failed", entity_type="user", entity_id=user["id"],
                    details={"reason": "account_disabled"},
                )
                failed = True
            elif user["locked_until"] and user["locked_until"] > now:
                CaseStore._audit(
                    connection, case_id=None, actor=username,
                    action="auth.login_blocked", entity_type="user", entity_id=user["id"],
                    details={"reason": "account_locked"},
                )
                locked = True
            elif not _password_matches(password, user["password_hash"]):
                attempts = int(user["failed_attempts"]) + 1
                lock_until = (
                    (datetime.now(UTC) + timedelta(minutes=LOGIN_LOCK_MINUTES))
                    .isoformat(timespec="seconds").replace("+00:00", "Z")
                    if attempts >= LOGIN_FAILURE_LIMIT else ""
                )
                connection.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?",
                    (attempts, lock_until, now, user["id"]),
                )
                CaseStore._audit(
                    connection, case_id=None, actor=username,
                    action="auth.login_failed", entity_type="user", entity_id=user["id"],
                    details={"reason": "invalid_credentials", "failed_attempts": attempts},
                )
                failed = True
                locked = bool(lock_until)
            else:
                connection.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = '', last_login_at = ?, updated_at = ? "
                    "WHERE id = ?",
                    (now, now, user["id"]),
                )
                CaseStore._audit(
                    connection, case_id=None, actor=username,
                    action="auth.login_succeeded", entity_type="user", entity_id=user["id"],
                    details={"role": user["role"]},
                )
                principal = {"id": user["id"], "username": user["username"], "role": user["role"]}

        if locked:
            raise AuthenticationError("Account is temporarily locked after repeated failed logins.")
        if failed or principal is None:
            raise AuthenticationError("Invalid username or password.")
        return principal

    def authorize(self, principal: dict[str, Any], permission: str) -> None:
        role = principal.get("role")
        if permission not in ROLE_PERMISSIONS.get(role, frozenset()):
            raise AuthorizationError(
                f"Operator '{principal.get('username', 'unknown')}' with role '{role}' "
                f"does not have permission '{permission}'."
            )

    def create_user(self, username: str, password: str, role: str, *, actor: str) -> dict[str, Any]:
        username = _validate_username(username)
        if role not in USER_ROLES:
            raise ValidationError(f"Role must be one of: {', '.join(USER_ROLES)}.")
        encoded, record_id, now = _password_hash(password), _new_id(), utc_now()
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._require_admin_actor(connection, actor)
            try:
                connection.execute(
                    "INSERT INTO users(id,username,password_hash,role,is_active,created_at,updated_at) "
                    "VALUES(?,?,?,?,1,?,?)",
                    (record_id, username, encoded, role, now, now),
                )
            except sqlite3.IntegrityError as exc:
                if "username" in str(exc).lower():
                    raise ValidationError(f"Username already exists: {username}") from exc
                raise
            CaseStore._audit(
                connection, case_id=None, actor=actor, action="auth.user_created",
                entity_type="user", entity_id=record_id, details={"username": username, "role": role},
            )
            row = connection.execute("SELECT * FROM users WHERE id = ?", (record_id,)).fetchone()
        return self._public_user(row)

    def list_users(self, *, actor: str) -> list[dict[str, Any]]:
        with self._session() as connection:
            self._require_admin_actor(connection, actor)
            rows = connection.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
        return [self._public_user(row) for row in rows]

    def set_user_role(self, username: str, role: str, *, actor: str) -> dict[str, Any]:
        username = _validate_username(username)
        if role not in USER_ROLES:
            raise ValidationError(f"Role must be one of: {', '.join(USER_ROLES)}.")
        now = utc_now()
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._require_admin_actor(connection, actor)
            user = connection.execute(
                "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
            ).fetchone()
            if user is None:
                raise NotFoundError(f"User not found: {username}")
            if user["is_active"] and user["role"] == "administrator" and role != "administrator":
                admins = int(connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'administrator' AND is_active = 1"
                ).fetchone()[0])
                if admins <= 1:
                    raise ValidationError("Cannot demote the last active administrator.")
            connection.execute("UPDATE users SET role = ?, updated_at = ? WHERE id = ?", (role, now, user["id"]))
            CaseStore._audit(
                connection, case_id=None, actor=actor, action="auth.user_role_changed",
                entity_type="user", entity_id=user["id"], details={"from": user["role"], "to": role},
            )
            updated = connection.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        return self._public_user(updated)

    def set_user_active(self, username: str, active: bool, *, actor: str) -> dict[str, Any]:
        username = _validate_username(username)
        if not isinstance(active, bool):
            raise ValidationError("User active state must be a boolean.")
        now = utc_now()
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._require_admin_actor(connection, actor)
            user = connection.execute(
                "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
            ).fetchone()
            if user is None:
                raise NotFoundError(f"User not found: {username}")
            if not active and user["is_active"] and user["role"] == "administrator":
                admins = int(connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'administrator' AND is_active = 1"
                ).fetchone()[0])
                if admins <= 1:
                    raise ValidationError("Cannot disable the last active administrator.")
            connection.execute(
                "UPDATE users SET is_active = ?, failed_attempts = 0, locked_until = '', updated_at = ? WHERE id = ?",
                (1 if active else 0, now, user["id"]),
            )
            CaseStore._audit(
                connection, case_id=None, actor=actor,
                action="auth.user_enabled" if active else "auth.user_disabled",
                entity_type="user", entity_id=user["id"], details={"username": user["username"]},
            )
            updated = connection.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        return self._public_user(updated)

    def change_password(self, username: str, current_password: str, new_password: str) -> None:
        principal = self.authenticate_user(username, current_password)
        encoded, now = _password_hash(new_password), utc_now()
        with self._session() as connection:
            connection.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = '', updated_at = ? WHERE id = ?",
                (encoded, now, principal["id"]),
            )
            CaseStore._audit(
                connection, case_id=None, actor=principal["username"],
                action="auth.password_changed", entity_type="user", entity_id=principal["id"],
            )

    def set_authenticated_password(self, principal: dict[str, Any], new_password: str) -> None:
        encoded = _password_hash(new_password)
        now = utc_now()
        with self._session() as connection:
            user = connection.execute(
                "SELECT * FROM users WHERE id = ? AND is_active = 1",
                (principal.get("id"),),
            ).fetchone()
            if user is None or user["username"] != principal.get("username"):
                raise AuthenticationError("Authenticated operator account is no longer active.")
            connection.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = '', updated_at = ? "
                "WHERE id = ?",
                (encoded, now, user["id"]),
            )
            CaseStore._audit(
                connection, case_id=None, actor=user["username"],
                action="auth.password_changed", entity_type="user", entity_id=user["id"],
            )

    def make_anchor_manifest(self) -> dict[str, Any]:
        """Create a data-minimized checkpoint for storage outside this database's trust boundary."""
        with self._session() as connection:
            connection.execute("BEGIN")
            metadata = connection.execute(
                "SELECT value FROM system_metadata WHERE key = 'database_id'"
            ).fetchone()
            if metadata is None:
                raise ValidationError("Database identity metadata is missing.")
            audit_rows = connection.execute("SELECT * FROM audit_log ORDER BY rowid").fetchall()
            custody_rows = connection.execute("SELECT * FROM custody_entries ORDER BY rowid").fetchall()

        audit_previous = "GENESIS"
        for row in audit_rows:
            digest = self._chain_hash(self._audit_payload(row, audit_previous))
            if row["previous_hash"] != audit_previous or row["entry_hash"] != digest:
                raise ValidationError(f"Cannot anchor an invalid audit chain at record {row['id']}.")
            audit_previous = digest

        custody_previous: dict[str, str] = {}
        custody_counts: dict[str, int] = {}
        for row in custody_rows:
            evidence_id = row["evidence_id"]
            previous = custody_previous.get(evidence_id, "GENESIS")
            digest = self._chain_hash(self._custody_payload(row, previous))
            if row["previous_hash"] != previous or row["entry_hash"] != digest:
                raise ValidationError(f"Cannot anchor an invalid custody chain at record {row['id']}.")
            custody_previous[evidence_id] = digest
            custody_counts[evidence_id] = custody_counts.get(evidence_id, 0) + 1

        manifest = {
            "format": "unison-audit-anchor-v1",
            "database_id": metadata["value"],
            "created_at": utc_now(),
            "schema_version": 3,
            "audit": {"entries": len(audit_rows), "head": audit_previous},
            "custody": {
                evidence_id: {"entries": count, "head": custody_previous[evidence_id]}
                for evidence_id, count in sorted(custody_counts.items())
            },
        }
        manifest["anchor_sha256"] = hashlib.sha256(_json(manifest).encode("utf-8")).hexdigest()
        return manifest

    def verify_anchor_manifest(self, manifest: dict[str, Any]) -> dict[str, Any]:
        """Verify that a saved checkpoint is a valid prefix of the current local chains."""
        if not isinstance(manifest, dict) or manifest.get("format") != "unison-audit-anchor-v1":
            return {"ok": False, "reason": "unsupported_anchor_format"}
        if manifest.get("schema_version") != 3:
            return {"ok": False, "reason": "unsupported_anchor_schema"}
        if not isinstance(manifest.get("database_id"), str) or not manifest["database_id"]:
            return {"ok": False, "reason": "invalid_database_identity"}
        audit_checkpoint = manifest.get("audit")
        custody_checkpoint = manifest.get("custody")
        if not isinstance(audit_checkpoint, dict) or not isinstance(custody_checkpoint, dict):
            return {"ok": False, "reason": "invalid_anchor_structure"}
        supplied_digest = manifest.get("anchor_sha256")
        payload = {key: value for key, value in manifest.items() if key != "anchor_sha256"}
        expected_digest = hashlib.sha256(_json(payload).encode("utf-8")).hexdigest()
        if not isinstance(supplied_digest, str) or not secrets.compare_digest(supplied_digest, expected_digest):
            return {"ok": False, "reason": "anchor_digest_invalid"}

        with self._session() as connection:
            metadata = connection.execute(
                "SELECT value FROM system_metadata WHERE key = 'database_id'"
            ).fetchone()
            audit_rows = connection.execute("SELECT * FROM audit_log ORDER BY rowid").fetchall()
            custody_rows = connection.execute("SELECT * FROM custody_entries ORDER BY rowid").fetchall()

        if metadata is None or manifest.get("database_id") != metadata["value"]:
            return {"ok": False, "reason": "database_identity_mismatch"}

        audit_previous = "GENESIS"
        audit_prefix_head = "GENESIS"
        audit_limit = audit_checkpoint.get("entries")
        if isinstance(audit_limit, bool) or not isinstance(audit_limit, int) or audit_limit < 0:
            return {"ok": False, "reason": "invalid_audit_checkpoint"}
        if len(audit_rows) < audit_limit:
            return {"ok": False, "reason": "audit_history_truncated"}
        for index, row in enumerate(audit_rows):
            digest = self._chain_hash(self._audit_payload(row, audit_previous))
            if row["previous_hash"] != audit_previous or row["entry_hash"] != digest:
                return {"ok": False, "reason": "audit_chain_invalid", "record_id": row["id"]}
            audit_previous = digest
            if index + 1 == audit_limit:
                audit_prefix_head = digest
        if audit_prefix_head != audit_checkpoint.get("head"):
            return {"ok": False, "reason": "audit_checkpoint_mismatch"}

        custody_state: dict[str, dict[str, Any]] = {}
        for row in custody_rows:
            evidence_id = row["evidence_id"]
            state = custody_state.setdefault(evidence_id, {"entries": 0, "head": "GENESIS"})
            digest = self._chain_hash(self._custody_payload(row, state["head"]))
            if row["previous_hash"] != state["head"] or row["entry_hash"] != digest:
                return {"ok": False, "reason": "custody_chain_invalid", "record_id": row["id"]}
            state["entries"] += 1
            state["head"] = digest

        checkpoints = custody_checkpoint
        for evidence_id, checkpoint in checkpoints.items():
            if not isinstance(checkpoint, dict):
                return {"ok": False, "reason": "invalid_custody_checkpoint"}
            count = checkpoint.get("entries")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                return {"ok": False, "reason": "invalid_custody_checkpoint"}
            state = custody_state.get(evidence_id)
            if count == 0:
                current_head = "GENESIS"
                current_count = 0
            elif state is None or state["entries"] < count:
                return {"ok": False, "reason": "custody_history_truncated", "evidence_id": evidence_id}
            else:
                current_head = None
                current_count = 0
                previous = "GENESIS"
                for row in custody_rows:
                    if row["evidence_id"] != evidence_id:
                        continue
                    digest = self._chain_hash(self._custody_payload(row, previous))
                    previous = digest
                    current_count += 1
                    if current_count == count:
                        current_head = digest
                        break
            if current_head != checkpoint.get("head"):
                return {"ok": False, "reason": "custody_checkpoint_mismatch", "evidence_id": evidence_id}

        return {
            "ok": True,
            "reason": "anchor_is_valid_prefix",
            "anchored_audit_entries": audit_limit,
            "current_audit_entries": len(audit_rows),
            "anchored_custody_chains": len(checkpoints),
            "current_custody_chains": len(custody_state),
        }

    def health_check(self) -> dict[str, Any]:
        """Check SQLite consistency, schema compatibility, foreign keys, and hash chains."""
        with self._session() as connection:
            quick_check_rows = connection.execute("PRAGMA quick_check").fetchall()
            schema_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            foreign_keys_enabled = bool(connection.execute("PRAGMA foreign_keys").fetchone()[0])
            foreign_key_violations = connection.execute("PRAGMA foreign_key_check").fetchall()
            journal_mode = str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            user_count = int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])

        chains = self.verify_chains()
        checks: dict[str, bool] = {
            "sqlite_quick_check": bool(quick_check_rows) and all(row[0] == "ok" for row in quick_check_rows),
            "schema_version_supported": schema_version == 3,
            "foreign_keys_enabled": foreign_keys_enabled,
            "authentication_configured": (
                user_count > 0 or os.environ.get("UNISON_REQUIRE_AUTH", "").lower() not in {"1", "true", "yes"}
            ),
            "encryption_configured": (
                self._encrypted or os.environ.get("UNISON_REQUIRE_ENCRYPTION", "").lower() not in {"1", "true", "yes"}
            ),
            "foreign_key_consistency": not foreign_key_violations,
            "audit_chain": chains["audit"]["ok"],
            "custody_chains": chains["custody"]["ok"],
        }
        if not self._memory and self.database_path is not None and os.name == "posix":
            try:
                permissions = stat.S_IMODE(self.database_path.stat().st_mode)
                checks["database_permissions_restricted"] = (permissions & 0o077) == 0
                if self._encrypted:
                    metadata_permissions = stat.S_IMODE(key_info_path(self.database_path).stat().st_mode)
                    checks["key_metadata_permissions_restricted"] = (metadata_permissions & 0o077) == 0
            except OSError:
                checks["database_permissions_restricted"] = False
                if self._encrypted:
                    checks["key_metadata_permissions_restricted"] = False

        database_size = (
            self.database_path.stat().st_size
            if self.database_path is not None and self.database_path.exists()
            else 0
        )
        return {
            "ok": all(checks.values()),
            "database_kind": "memory" if self._memory else "local_file",
            "database_encrypted": self._encrypted,
            "operator_accounts": user_count,
            "database_size_bytes": database_size,
            "journal_mode": journal_mode,
            "schema_version": schema_version,
            "checks": checks,
            "chain_summary": chains,
        }

    def generate_report(self, case_ref: str | None = None) -> dict[str, Any]:
        """Return aggregate intelligence counts without exposing notes or evidence contents."""
        with self._session() as connection:
            if case_ref is not None:
                case = self._require_case(connection, case_ref)
                case_id = case["id"]
                tables = {
                    "subjects": "subjects",
                    "relationships": "relationships",
                    "events": "case_events",
                    "notes": "case_notes",
                    "evidence": "evidence",
                }
                counts: dict[str, int] = {}
                for label, table in tables.items():
                    row = connection.execute(
                        "SELECT COUNT(*) FROM " + table + " WHERE case_id = ?",
                        (case_id,),
                    ).fetchone()
                    counts[label] = int(row[0])
                custody_row = connection.execute(
                    "SELECT COUNT(*) FROM custody_entries "
                    "INNER JOIN evidence ON evidence.id = custody_entries.evidence_id "
                    "WHERE evidence.case_id = ?",
                    (case_id,),
                ).fetchone()
                counts["custody_entries"] = int(custody_row[0])

                subject_rows = connection.execute(
                    "SELECT kind, COUNT(*) AS total FROM subjects "
                    "WHERE case_id = ? GROUP BY kind ORDER BY kind",
                    (case_id,),
                ).fetchall()
                recent_rows = connection.execute(
                    "SELECT action, entity_type, occurred_at FROM audit_log "
                    "WHERE case_id = ? ORDER BY rowid DESC LIMIT 10",
                    (case_id,),
                ).fetchall()
                return {
                    "generated_at": utc_now(),
                    "scope": "case",
                    "case": dict(case),
                    "counts": counts,
                    "subjects_by_kind": {row["kind"]: int(row["total"]) for row in subject_rows},
                    "recent_activity": [dict(row) for row in recent_rows],
                }

            tables = {
                "cases": "cases",
                "subjects": "subjects",
                "relationships": "relationships",
                "events": "case_events",
                "notes": "case_notes",
                "evidence": "evidence",
                "custody_entries": "custody_entries",
                "audit_entries": "audit_log",
            }
            totals: dict[str, int] = {}
            for label, table in tables.items():
                row = connection.execute("SELECT COUNT(*) FROM " + table).fetchone()
                totals[label] = int(row[0])

            status_rows = connection.execute(
                "SELECT status, COUNT(*) AS total FROM cases GROUP BY status"
            ).fetchall()
            priority_rows = connection.execute(
                "SELECT priority, COUNT(*) AS total FROM cases GROUP BY priority"
            ).fetchall()
            subject_rows = connection.execute(
                "SELECT kind, COUNT(*) AS total FROM subjects GROUP BY kind ORDER BY kind"
            ).fetchall()
            recent_rows = connection.execute(
                "SELECT action, entity_type, occurred_at FROM audit_log "
                "ORDER BY rowid DESC LIMIT 10"
            ).fetchall()

        return {
            "generated_at": utc_now(),
            "scope": "workspace",
            "totals": totals,
            "cases_by_status": {row["status"]: int(row["total"]) for row in status_rows},
            "cases_by_priority": {row["priority"]: int(row["total"]) for row in priority_rows},
            "subjects_by_kind": {row["kind"]: int(row["total"]) for row in subject_rows},
            "recent_activity": [dict(row) for row in recent_rows],
        }

    def list_audit(self, case_ref: str | None = None, *, limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or limit < 1 or limit > 1000:
            raise ValidationError("Audit limit must be between 1 and 1000.")
        with self._session() as connection:
            if case_ref:
                case = self._require_case(connection, case_ref)
                rows = connection.execute("SELECT * FROM audit_log WHERE case_id = ? ORDER BY rowid DESC LIMIT ?", (case["id"], limit)).fetchall()
            else:
                rows = connection.execute("SELECT * FROM audit_log ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            result.append(item)
        return result

    def export_case(self, case_ref: str) -> dict[str, Any]:
        with self._session() as connection:
            connection.execute("BEGIN")
            case = self._require_case(connection, case_ref)
            case_id = case["id"]
            subjects = connection.execute("SELECT * FROM subjects WHERE case_id = ? ORDER BY created_at", (case_id,)).fetchall()
            relationships = connection.execute("SELECT * FROM relationships WHERE case_id = ? ORDER BY created_at", (case_id,)).fetchall()
            events = connection.execute("SELECT * FROM case_events WHERE case_id = ? ORDER BY occurred_at", (case_id,)).fetchall()
            notes = connection.execute("SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at", (case_id,)).fetchall()
            evidence = connection.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY acquired_at", (case_id,)).fetchall()
            evidence_data = []
            for item in evidence:
                entry = dict(item)
                custody = connection.execute("SELECT * FROM custody_entries WHERE evidence_id = ? ORDER BY rowid", (item["id"],)).fetchall()
                entry["custody"] = [dict(c) for c in custody]
                evidence_data.append(entry)
            audit = connection.execute("SELECT * FROM audit_log WHERE case_id = ? ORDER BY rowid", (case_id,)).fetchall()
        return {
            "schema_version": 2,
            "exported_at": utc_now(),
            "case": dict(case),
            "subjects": [dict(row) for row in subjects],
            "relationships": [dict(row) for row in relationships],
            "events": [dict(row) for row in events],
            "notes": [dict(row) for row in notes],
            "evidence": evidence_data,
            "audit": [{**dict(row), "details": json.loads(row["details_json"])} for row in audit],
        }
