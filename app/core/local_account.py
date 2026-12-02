"""Store one local desktop account with a salted password verifier."""

from contextlib import closing
from hashlib import pbkdf2_hmac
from hmac import compare_digest
from pathlib import Path
from secrets import token_bytes
import sqlite3

ITERATIONS = 600_000


def _derive(password: str, salt: bytes) -> bytes:
    return pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)


class LocalAccount:
    def __init__(self, path: Path) -> None:
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(self.path, timeout=3)

    def _read(self) -> tuple[str, bytes, bytes] | None:
        if not self.path.exists():
            return None
        with closing(self._connect()) as db:
            return db.execute("SELECT username, salt, verifier FROM account WHERE id = 1").fetchone()

    def configured(self) -> bool:
        return self._read() is not None

    def verify(self, username: str, password: str) -> bool:
        row = self._read()
        return bool(row and len(password) <= 256 and
                    compare_digest(_derive(password, row[1]), row[2]) and username.strip() == row[0])

    def save(self, username: str, password: str, *, current_password: str | None = None) -> None:
        username = username.strip()
        if not 1 <= len(username) <= 64:
            raise ValueError("Kullanıcı adı 1–64 karakter olmalı.")
        if not 8 <= len(password) <= 256:
            raise ValueError("Şifre 8–256 karakter olmalı.")
        salt = token_bytes(32)
        verifier = _derive(password, salt)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS account (
                id INTEGER PRIMARY KEY CHECK (id = 1), username TEXT NOT NULL,
                salt BLOB NOT NULL, verifier BLOB NOT NULL)""")
            existing = db.execute("SELECT salt, verifier FROM account WHERE id = 1").fetchone()
            if existing is None and current_password is None:
                db.execute("INSERT INTO account VALUES (1, ?, ?, ?)", (username, salt, verifier))
            elif existing and current_password is not None:
                if len(current_password) > 256 or not compare_digest(
                    _derive(current_password, existing[0]), existing[1]
                ):
                    raise ValueError("Mevcut şifre hatalı.")
                db.execute("UPDATE account SET username = ?, salt = ?, verifier = ? WHERE id = 1",
                           (username, salt, verifier))
            else:
                raise ValueError("Hesap durumu değişti. Uygulamayı yeniden aç.")

