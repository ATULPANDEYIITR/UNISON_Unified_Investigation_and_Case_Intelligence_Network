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
from .store import (
    CASE_STATUSES,
    CUSTODY_ACTIONS,
    PRIORITIES,
    SUBJECT_KINDS,
    CaseStore,
    UNISONError,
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
                        help="Operator label stored in audit records (or UNISON_ACTOR).")
    parser.add_argument("--version", action="version", version=f"UNISON {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="Initialize or upgrade the local database.")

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


def run(args: argparse.Namespace) -> int:
    store = CaseStore(args.db)
    actor = args.actor
    if args.command == "init":
        _emit({"database": str(Path(args.db).expanduser()), "status": "ready", "version": __version__})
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
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (UNISONError, OSError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
