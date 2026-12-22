"""Compatibility entry point for the UNISON Python CLI."""

from __future__ import annotations

from unison.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
