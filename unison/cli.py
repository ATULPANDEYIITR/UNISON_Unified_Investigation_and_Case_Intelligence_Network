"""Command-line interface for UNISON."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .crypto import EncryptionError, create_encrypted_database, key_info_path
from .store import (
    CASE_STATUSES,
    CUSTODY_ACTIONS,
    PRIORITIES,
    SUBJECT_KINDS,
    USER_ROLES,
    AuthenticationError,
    AuthorizationError,
    CaseStore,
    UNISONError,
    ValidationError,
)


def _emit(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _default_database() -> str:
    override = os.environ.get("UNISON_DB_PATH")
    if override:
        return override
    return str(Path.home() / ".local" / "share" / "unison" / "unison.sqlite3")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="unison",
        description="Local-first investigation case, subject, event, and evidence register.",
    )
    parser.add_argument("--db", default=_default_database(), help="SQLite database path (or UNISON_DB_PATH).")
    parser.add_argument("--actor", default=os.environ.get("UNISON_ACTOR") or getpass.getuser(),
                        help="Legacy operator label used only before authentication is enabled.")
    parser.add_argument("--username", default=os.environ.get("UNISON_USERNAME"),
                        help="Authenticated operator account (or UNISON_USERNAME).")
    parser.add_argument("--version", action="version", version=f"UNISON {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="Initialize or upgrade the local database.")

    auth = commands.add_parser("auth", help="Manage authenticated operator accounts.")
    auth_commands = auth.add_subparsers(dest="auth_command", required=True)
    bootstrap = auth_commands.add_parser("bootstrap", help="Create the first administrator account.")
    bootstrap.add_argument("--admin-username", required=True)
    add_user = auth_commands.add_parser("add-user", help="Create another operator account (administrator only).")
    add_user.add_argument("new_username")
    add_user.add_argument("--role", choices=USER_ROLES, required=True)
    auth_commands.add_parser("list-users", help="List operator accounts (administrator only).")
    set_role = auth_commands.add_parser("set-role", help="Change an operator role (administrator only).")
    set_role.add_argument("target_username")
    set_role.add_argument("role", choices=USER_ROLES)
    disable_user = auth_commands.add_parser("disable-user", help="Disable an operator account (administrator only).")
    disable_user.add_argument("target_username")
    enable_user = auth_commands.add_parser("enable-user", help="Enable an operator account (administrator only).")
    enable_user.add_argument("target_username")
    auth_commands.add_parser("password", help="Change the authenticated operator's password.")

    crypto = commands.add_parser("crypto", help="Manage encrypted database copies and key rotation.")
    crypto_commands = crypto.add_subparsers(dest="crypto_command", required=True)
    crypto_commands.add_parser("init", help="Create a new encrypted database.")
    encrypt_db = crypto_commands.add_parser("encrypt", help="Create an encrypted copy of an existing plaintext database.")
    encrypt_db.add_argument("--output", required=True)
    rekey_db = crypto_commands.add_parser("rekey", help="Create a re-encrypted copy using a new passphrase.")
    rekey_db.add_argument("--output", required=True)

    anchor = commands.add_parser("anchor", help="Create and verify detached audit-chain checkpoints.")
    anchor_commands = anchor.add_subparsers(dest="anchor_command", required=True)
    anchor_create = anchor_commands.add_parser("create", help="Write a hash-only audit checkpoint to a new file.")
    anchor_create.add_argument("--output", required=True)
    anchor_verify = anchor_commands.add_parser("verify", help="Verify the database against a saved checkpoint.")
    anchor_verify.add_argument("--input", required=True)

    case = commands.add_parser("case", help="Manage investigation cases.")
    case_commands = case.add_subparsers(dest="case_command", required=True)
    create_case = case_commands.add_parser("create", help="Create a case.")
    create_case.add_argument("--number", required=True)
    create_case.add_argument("--title", required=True)
    create_case.add_argument("--description", default="")
    create_case.add_argument("--priority", choices=PRIORITIES, default="normal")
    list_case = case_commands.add_parser("list", help="Search and page through cases.")
    list_case.add_argument("--status", choices=CASE_STATUSES)
    list_case.add_argument("--priority", choices=PRIORITIES)
    list_case.add_argument("--query", help="Search case number, title, and description.")
    list_case.add_argument("--limit", type=int, default=100)
    list_case.add_argument("--offset", type=int, default=0)
    show_case = case_commands.add_parser("show", help="Show a case and its linked records.")
    show_case.add_argument("case_ref")
    status_case = case_commands.add_parser("status", help="Change case status.")
    status_case.add_argument("case_ref")
    status_case.add_argument("status", choices=CASE_STATUSES)

    subject = commands.add_parser("subject", help="Manage case subjects and network links.")
    subject_commands = subject.add_subparsers(dest="subject_command", required=True)
    add_subject = subject_commands.add_parser("add", help="Add a person, organization, asset, or other subject.")
    add_subject.add_argument("case_ref")
    add_subject.add_argument("--kind", choices=SUBJECT_KINDS, required=True)
    add_subject.add_argument("--name", required=True)
    add_subject.add_argument("--details", default="")
    list_subject = subject_commands.add_parser("list", help="List subjects for a case.")
    list_subject.add_argument("case_ref")
    link_subject = subject_commands.add_parser("link", help="Record a relationship between two case subjects.")
    link_subject.add_argument("case_ref")
    link_subject.add_argument("source_id")
    link_subject.add_argument("target_id")
    link_subject.add_argument("--relationship", required=True)
    link_subject.add_argument("--evidence-id")

    event = commands.add_parser("event", help="Manage the case event timeline.")
    event_commands = event.add_subparsers(dest="event_command", required=True)
    event_add = event_commands.add_parser("add", help="Append a timeline event.")
    event_add.add_argument("case_ref")
    event_add.add_argument("--type", dest="event_type", required=True)
    event_add.add_argument("--description", required=True)
    event_add.add_argument("--occurred-at", help="ISO 8601 timestamp with timezone.")
    event_add.add_argument("--location", default="")
    event_list = event_commands.add_parser("list", help="List timeline events in occurrence order.")
    event_list.add_argument("case_ref")
    event_list.add_argument("--type", dest="event_type")
    event_list.add_argument("--limit", type=int, default=100)
    event_list.add_argument("--offset", type=int, default=0)

    evidence = commands.add_parser("evidence", help="Register evidence and preserve custody history.")
    evidence_commands = evidence.add_subparsers(dest="evidence_command", required=True)
    add_evidence = evidence_commands.add_parser("add", help="Hash and register an existing local file.")
    add_evidence.add_argument("case_ref")
    add_evidence.add_argument("--label", required=True)
    add_evidence.add_argument("--source", required=True, help="Existing regular file; UNISON does not copy it.")
    add_evidence.add_argument("--acquired-by", help="Defaults to --actor.")
    add_evidence.add_argument("--notes", default="")
    list_evidence = evidence_commands.add_parser("list", help="List evidence for a case.")
    list_evidence.add_argument("case_ref")
    custody = evidence_commands.add_parser("custody", help="Append a chain-of-custody event.")
    custody.add_argument("evidence_id")
    custody.add_argument("--action", choices=CUSTODY_ACTIONS, required=True)
    custody.add_argument("--notes", default="")
    custody.add_argument("--occurred-at", help="ISO 8601 timestamp with timezone.")
    custody_list = evidence_commands.add_parser("custody-list", help="List custody events for evidence.")
    custody_list.add_argument("evidence_id")
    verify = evidence_commands.add_parser("verify", help="Re-hash registered evidence source files.")
    verify.add_argument("case_ref", nargs="?")

    note = commands.add_parser("note", help="Append a case note.")
    note_add = note.add_subparsers(dest="note_command", required=True).add_parser("add")
    note_add.add_argument("case_ref")
    note_add.add_argument("--body", required=True)

    audit = commands.add_parser("audit", help="Read append-only audit records.")
    audit.add_argument("case_ref", nargs="?")
    audit.add_argument("--limit", type=int, default=100)

    commands.add_parser("integrity", help="Verify audit and custody hash chains.")

    doctor = commands.add_parser("doctor", help="Check database health and hash-chain integrity.")
    doctor.add_argument("--quiet", action="store_true", help="Suppress output but retain the health-based exit code.")

    report = commands.add_parser("report", help="Summarize the workspace or one case.")
    report.add_argument("case_ref", nargs="?", help="Optional case number or case ID.")

    export = commands.add_parser("export", help="Export a complete case record as JSON.")
    export.add_argument("case_ref")
    export.add_argument("--output", help="New file path. Existing files are never overwritten.")

    backup = commands.add_parser("backup", help="Create a consistent SQLite database backup.")
    backup.add_argument("--output", required=True, help="New backup file path. Existing files are never overwritten.")

    return parser


def _write_export(path: str, content: str) -> None:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(target, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.write("\n")
    except Exception:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _secret(prompt: str, env_name: str, *, confirm: bool = False) -> str:
    value = os.environ.get(env_name)
    if value:
        return value
    first = getpass.getpass(prompt)
    if confirm:
        second = getpass.getpass("Confirm: ")
        if first != second:
            raise ValidationError("The entered values do not match.")
    return first


def _open_store(database: str) -> CaseStore:
    passphrase = None
    if key_info_path(database).exists():
        passphrase = _secret("Database passphrase: ", "UNISON_DB_PASSPHRASE")
    return CaseStore(database, encryption_passphrase=passphrase)


def _permission_for(args: argparse.Namespace) -> str | None:
    if args.command == "case":
        return {"create": "case.create", "list": "case.read", "show": "case.export",
                "status": "case.update"}.get(args.case_command)
    if args.command == "subject":
        return "subjects.write" if args.subject_command in {"add", "link"} else "subjects.read"
    if args.command == "event":
        return "events.write" if args.event_command == "add" else "events.read"
    if args.command == "evidence":
        return {
            "add": "evidence.register", "list": "evidence.read",
            "custody": "evidence.custody", "custody-list": "evidence.read",
            "verify": "evidence.verify",
        }.get(args.evidence_command)
    if args.command == "note":
        return "notes.write"
    if args.command == "audit":
        return "audit.read"
    if args.command == "integrity":
        return "integrity.read"
    if args.command == "doctor":
        return "system.health"
    if args.command == "report":
        return "report.read"
    if args.command == "export":
        return "case.export"
    if args.command == "backup":
        return "backup.create"
    if args.command == "anchor":
        return "anchor.create" if args.anchor_command == "create" else "anchor.verify"
    if args.command == "crypto" and args.crypto_command == "rekey":
        return "database.rekey"
    if args.command == "auth":
        return None if args.auth_command == "password" else "users.manage"
    return None


def _authenticate_command(args: argparse.Namespace, store: CaseStore) -> tuple[str, dict[str, Any] | None]:
    users_exist = store.has_users()
    require_auth = os.environ.get("UNISON_REQUIRE_AUTH", "").lower() in {"1", "true", "yes"}
    if args.command == "auth" and args.auth_command == "bootstrap":
        if users_exist:
            raise AuthorizationError("Operator accounts have already been initialized.")
        return args.admin_username, None

    if args.command == "auth" and args.auth_command == "password":
        if not users_exist or not args.username:
            raise AuthenticationError("An authenticated operator account is required.")
        current_password = _secret("Current operator password: ", "UNISON_AUTH_PASSWORD")
        principal = store.authenticate_user(args.username, current_password)
        return principal["username"], principal

    if not users_exist:
        if require_auth:
            raise AuthorizationError("No operator account exists. Run auth bootstrap before using this deployment.")
        return args.actor, None

    username = args.username
    if not username:
        raise AuthenticationError("Authentication is enabled. Supply --username or set UNISON_USERNAME.")
    password = _secret("Operator password: ", "UNISON_AUTH_PASSWORD")
    principal = store.authenticate_user(username, password)
    permission = _permission_for(args)
    if permission is not None:
        store.authorize(principal, permission)
    return principal["username"], principal


def run(args: argparse.Namespace) -> int:
    if args.command == "crypto" and args.crypto_command == "init":
        passphrase = _secret("New database passphrase: ", "UNISON_DB_PASSPHRASE", confirm=True)
        result = create_encrypted_database(args.db, passphrase)
        store = CaseStore(args.db, encryption_passphrase=passphrase)
        _emit({**result, "schema_version": 3, "status": "ready"})
        return 0

    if args.command == "crypto" and args.crypto_command == "encrypt":
        source_store = _open_store(args.db)
        actor, principal = _authenticate_command(args, source_store)
        if principal is not None:
            source_store.authorize(principal, "database.rekey")
        passphrase = _secret("New database passphrase: ", "UNISON_NEW_DB_PASSPHRASE", confirm=True)
        result = source_store.create_encrypted_copy(args.output, passphrase)
        _emit(result)
        return 0

    store = _open_store(args.db)
    if args.command == "crypto" and args.crypto_command == "rekey":
        actor, principal = _authenticate_command(args, store)
        if principal is not None:
            store.authorize(principal, "database.rekey")
        passphrase = _secret("New database passphrase: ", "UNISON_NEW_DB_PASSPHRASE", confirm=True)
        _emit(store.create_encrypted_copy(args.output, passphrase))
        return 0

    actor, principal = _authenticate_command(args, store)

    if args.command == "init":
        _emit({
            "database": str(Path(args.db).expanduser()),
            "status": "ready",
            "version": __version__,
            "encrypted": store._encrypted,
            "authentication_enabled": store.has_users(),
        })
    elif args.command == "auth":
        if args.auth_command == "bootstrap":
            password = _secret("New administrator password: ", "UNISON_AUTH_PASSWORD", confirm=True)
            _emit(store.bootstrap_admin(args.admin_username, password))
        elif args.auth_command == "add-user":
            password = _secret("New operator password: ", "UNISON_NEW_AUTH_PASSWORD", confirm=True)
            _emit(store.create_user(args.new_username, password, args.role, actor=actor))
        elif args.auth_command == "list-users":
            _emit(store.list_users(actor=actor))
        elif args.auth_command == "set-role":
            _emit(store.set_user_role(args.target_username, args.role, actor=actor))
        elif args.auth_command == "disable-user":
            _emit(store.set_user_active(args.target_username, False, actor=actor))
        elif args.auth_command == "enable-user":
            _emit(store.set_user_active(args.target_username, True, actor=actor))
        elif args.auth_command == "password":
            new_password = _secret("New operator password: ", "UNISON_NEW_AUTH_PASSWORD", confirm=True)
            if principal is None:
                raise AuthenticationError("An authenticated operator account is required.")
            store.set_authenticated_password(principal, new_password)
            _emit({"username": actor, "status": "password_changed"})
    elif args.command == "case":
        if args.case_command == "create":
            _emit(store.create_case(args.number, args.title, description=args.description,
                                    priority=args.priority, actor=actor))
        elif args.case_command == "list":
            _emit(store.list_cases(
                args.status,
                priority=args.priority,
                query=args.query,
                limit=args.limit,
                offset=args.offset,
            ))
        elif args.case_command == "show":
            _emit(store.export_case(args.case_ref))
        elif args.case_command == "status":
            _emit(store.set_case_status(args.case_ref, args.status, actor=actor))
    elif args.command == "subject":
        if args.subject_command == "add":
            _emit(store.add_subject(args.case_ref, args.kind, args.name, details=args.details, actor=actor))
        elif args.subject_command == "list":
            _emit({"subjects": store.list_subjects(args.case_ref), "relationships": store.list_relationships(args.case_ref)})
        elif args.subject_command == "link":
            _emit(store.link_subjects(args.case_ref, args.source_id, args.target_id, args.relationship,
                                      evidence_id=args.evidence_id, actor=actor))
    elif args.command == "event":
        if args.event_command == "add":
            _emit(store.add_event(args.case_ref, args.event_type, args.description,
                                  occurred_at=args.occurred_at, location=args.location, actor=actor))
        elif args.event_command == "list":
            _emit(store.list_events(args.case_ref, event_type=args.event_type,
                                    limit=args.limit, offset=args.offset))
    elif args.command == "evidence":
        if args.evidence_command == "add":
            _emit(store.add_evidence(args.case_ref, args.label, args.source,
                                     acquired_by=args.acquired_by or actor, notes=args.notes, actor=actor))
        elif args.evidence_command == "list":
            _emit(store.list_evidence(args.case_ref))
        elif args.evidence_command == "custody":
            _emit(store.add_custody_entry(args.evidence_id, args.action, actor, notes=args.notes,
                                          occurred_at=args.occurred_at))
        elif args.evidence_command == "custody-list":
            _emit(store.list_custody(args.evidence_id))
        elif args.evidence_command == "verify":
            results = store.verify_evidence(args.case_ref)
            _emit({"results": results, "all_ok": all(item["ok"] for item in results)})
            return 0 if all(item["ok"] for item in results) else 2
    elif args.command == "note":
        _emit(store.add_note(args.case_ref, args.body, author=actor))
    elif args.command == "audit":
        _emit(store.list_audit(args.case_ref, limit=args.limit))
    elif args.command == "integrity":
        result = store.verify_chains()
        _emit(result)
        return 0 if result["ok"] else 2
    elif args.command == "doctor":
        result = store.health_check()
        if not args.quiet:
            _emit(result)
        return 0 if result["ok"] else 2
    elif args.command == "report":
        _emit(store.generate_report(args.case_ref))
    elif args.command == "export":
        data = store.export_case(args.case_ref)
        rendered = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
        if args.output:
            _write_export(args.output, rendered)
            _emit({"output": str(Path(args.output).expanduser()), "status": "written"})
        else:
            print(rendered)
    elif args.command == "backup":
        _emit(store.backup(args.output))
    elif args.command == "anchor":
        if args.anchor_command == "create":
            manifest = store.make_anchor_manifest()
            _write_export(args.output, json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))
            _emit({"output": str(Path(args.output).expanduser()), "anchor_sha256": manifest["anchor_sha256"],
                   "status": "written"})
        elif args.anchor_command == "verify":
            source = Path(args.input).expanduser()
            if source.is_symlink() or not source.is_file() or source.stat().st_size > 1_000_000:
                raise ValidationError("Anchor input must be a regular file no larger than 1 MB.")
            try:
                manifest = json.loads(source.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValidationError(f"Cannot read anchor manifest: {exc}") from exc
            result = store.verify_anchor_manifest(manifest)
            _emit(result)
            return 0 if result["ok"] else 2
    return 0




def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (UNISONError, EncryptionError, OSError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
