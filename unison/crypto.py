"""Optional SQLCipher-backed database encryption and key metadata helpers."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
from pathlib import Path
from typing import Any

KEY_INFO_VERSION = 1
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 128 * 1024 * 1024


class EncryptionError(Exception):
    """Raised when database encryption configuration or access fails."""


def key_info_path(database: str | os.PathLike[str]) -> Path:
    return Path(f"{Path(database).expanduser()}.keyinfo")


def _driver() -> Any:
    try:
        from sqlcipher3 import dbapi2
    except ImportError as exc:
        raise EncryptionError(
            "Encrypted databases require the optional dependency. Install with: "
            "python -m pip install '.[encrypted]'"
        ) from exc
    return dbapi2


def _validate_passphrase(passphrase: str) -> bytes:
    if not isinstance(passphrase, str) or not 12 <= len(passphrase) <= 1024:
        raise EncryptionError("Database passphrase must contain between 12 and 1024 characters.")
    if "\x00" in passphrase:
        raise EncryptionError("Database passphrase cannot contain NUL characters.")
    return passphrase.encode("utf-8")


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        _validate_passphrase(passphrase),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
        maxmem=SCRYPT_MAXMEM,
    )


def _read_key_info(database: str | os.PathLike[str]) -> dict[str, Any]:
    path = key_info_path(database)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise EncryptionError(f"Encryption key metadata is missing or unsafe: {path}") from exc

    try:
        file_info = os.fstat(descriptor)
        if not stat.S_ISREG(file_info.st_mode):
            raise EncryptionError("Encryption key metadata must be a regular file.")
        if file_info.st_size > 4096:
            raise EncryptionError("Encryption key metadata exceeds the 4 KB safety limit.")
        if os.name == "posix":
            if file_info.st_uid != os.geteuid():
                raise EncryptionError("Encryption key metadata must be owned by the current operator.")
            if stat.S_IMODE(file_info.st_mode) & 0o077:
                raise EncryptionError("Encryption key metadata permissions must exclude group and other users.")
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            descriptor = -1
            raw = stream.read(4097)
        if len(raw.encode("utf-8")) > 4096:
            raise EncryptionError("Encryption key metadata exceeds the 4 KB safety limit.")
        info = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EncryptionError(f"Cannot read encryption key metadata: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    if (
        not isinstance(info, dict)
        or info.get("format_version") != KEY_INFO_VERSION
        or info.get("kdf") != "scrypt"
        or info.get("n") != SCRYPT_N
        or info.get("r") != SCRYPT_R
        or info.get("p") != SCRYPT_P
    ):
        raise EncryptionError("Unsupported or invalid encryption key metadata.")
    try:
        salt = bytes.fromhex(info["salt"])
    except (KeyError, TypeError, ValueError) as exc:
        raise EncryptionError("Encryption metadata has an invalid salt.") from exc
    if len(salt) != 16:
        raise EncryptionError("Encryption metadata salt must be 16 bytes.")
    return info


def _write_key_info(database: str | os.PathLike[str], info: dict[str, Any]) -> None:
    path = key_info_path(database)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = json.dumps(info, sort_keys=True, indent=2) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        path.unlink(missing_ok=True)
        raise




def copy_key_info(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
    """Copy non-secret KDF metadata beside a database backup without overwriting."""
    info = _read_key_info(source)
    _write_key_info(target, info)

def _new_key_info() -> tuple[dict[str, Any], bytes]:
    salt = secrets.token_bytes(16)
    info = {
        "format_version": KEY_INFO_VERSION,
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt": salt.hex(),
    }
    return info, salt


def load_database_key(database: str | os.PathLike[str], passphrase: str) -> tuple[bytes, dict[str, Any]]:
    info = _read_key_info(database)
    salt = bytes.fromhex(info["salt"])
    try:
        return _derive_key(passphrase, salt), info
    except (ValueError, MemoryError) as exc:
        raise EncryptionError(f"Could not derive the database key: {exc}") from exc


def open_encrypted_database(
    database: str | os.PathLike[str],
    key: bytes,
    *,
    timeout: float = 10.0,
) -> Any:
    if len(key) != 32:
        raise EncryptionError("The derived database key must be 32 bytes.")
    driver = _driver()
    connection = driver.connect(str(database), timeout=timeout)
    connection.row_factory = driver.Row
    try:
        connection.execute(f'PRAGMA key = "x\'{key.hex()}\'"')
        connection.execute("PRAGMA cipher_memory_security = ON")
        connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
        version = connection.execute("PRAGMA cipher_version").fetchone()
        if version is None or not version[0]:
            raise EncryptionError("SQLCipher is unavailable or encryption is not active.")
        return connection
    except Exception as exc:
        connection.close()
        if isinstance(exc, EncryptionError):
            raise
        raise EncryptionError("Unable to unlock the encrypted database. Check the passphrase.") from exc


def create_encrypted_database(database: str | os.PathLike[str], passphrase: str) -> dict[str, Any]:
    target = Path(database).expanduser()
    metadata = key_info_path(target)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.is_symlink() or target.exists() or metadata.exists() or metadata.is_symlink():
        raise EncryptionError("Encrypted database or key metadata already exists; refusing to overwrite.")

    info, salt = _new_key_info()
    key = _derive_key(passphrase, salt)
    connection = None
    try:
        connection = open_encrypted_database(target, key)
        connection.execute("CREATE TABLE unison_encryption_probe (value TEXT NOT NULL)")
        connection.execute("INSERT INTO unison_encryption_probe(value) VALUES('sqlcipher-ready')")
        connection.commit()
        probe = connection.execute("SELECT value FROM unison_encryption_probe").fetchone()
        if probe is None or probe[0] != "sqlcipher-ready":
            raise EncryptionError("Encrypted database self-check failed.")
        connection.execute("DROP TABLE unison_encryption_probe")
        connection.commit()
        connection.close()
        connection = None
        _write_key_info(target, info)
        return {"database": str(target.resolve()), "encrypted": True, "cipher": "SQLCipher"}
    except Exception:
        if connection is not None:
            connection.close()
        target.unlink(missing_ok=True)
        metadata.unlink(missing_ok=True)
        raise


def encrypt_database_copy(
    source: str | os.PathLike[str],
    target: str | os.PathLike[str],
    passphrase: str,
    *,
    source_key: bytes | None = None,
) -> dict[str, Any]:
    source_path = Path(source).expanduser()
    target_path = Path(target).expanduser()
    metadata = key_info_path(target_path)
    if source_path.is_symlink() or not source_path.is_file():
        raise EncryptionError("Source database must be an existing regular, non-symlink file.")
    if source_path.resolve() == target_path.resolve(strict=False):
        raise EncryptionError("Encrypted output must differ from the source database.")
    target_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target_path.is_symlink() or target_path.exists() or metadata.exists() or metadata.is_symlink():
        raise EncryptionError("Encrypted output or key metadata already exists; refusing to overwrite.")

    info, salt = _new_key_info()
    target_key = _derive_key(passphrase, salt)
    driver = _driver()
    connection = None
    try:
        connection = driver.connect(str(source_path), timeout=10.0)
        if source_key is not None:
            connection.execute(f'PRAGMA key = "x\'{source_key.hex()}\'"')
            connection.execute("PRAGMA cipher_memory_security = ON")
        connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
        connection.execute(
            f'ATTACH DATABASE ? AS encrypted KEY "x\'{target_key.hex()}\'"',
            (str(target_path),),
        )
        connection.execute("SELECT sqlcipher_export('encrypted')").fetchone()
        connection.execute("DETACH DATABASE encrypted")
        connection.close()
        connection = None

        verification = open_encrypted_database(target_path, target_key)
        try:
            check = verification.execute("PRAGMA integrity_check").fetchone()
            if check is None or check[0] != "ok":
                raise EncryptionError("Encrypted copy failed SQLite integrity verification.")
            table_count = int(verification.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'"
            ).fetchone()[0])
        finally:
            verification.close()

        _write_key_info(target_path, info)
        try:
            os.chmod(target_path, 0o600)
        except OSError:
            pass
        return {
            "database": str(target_path.resolve()),
            "encrypted": True,
            "cipher": "SQLCipher",
            "tables": table_count,
        }
    except Exception:
        if connection is not None:
            connection.close()
        for candidate in (
            target_path,
            Path(f"{target_path}-wal"),
            Path(f"{target_path}-shm"),
            metadata,
        ):
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass
        raise
