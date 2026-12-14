"""Persistance SQLite. TOUTES les requêtes sont paramétrées (aucune concaténation SQL)."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rooms (
    name TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room TEXT NOT NULL REFERENCES rooms(name),
    sender TEXT NOT NULL,
    text TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_room ON messages(room, id);
"""


class UserExistsError(Exception):
    pass


class Storage:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            # Fichier de base créé en 0600 : lisible uniquement par l'utilisateur du service
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        self._conn = sqlite3.connect(self.path)
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # --- utilisateurs -------------------------------------------------------------------
    def create_user(self, username: str, pw_hash: str, now: float) -> None:
        try:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO users (username, pw_hash, created_at) VALUES (?, ?, ?)",
                    (username, pw_hash, now),
                )
        except sqlite3.IntegrityError as exc:
            raise UserExistsError(username) from exc

    def get_password_hash(self, username: str) -> str | None:
        row = self._conn.execute(
            "SELECT pw_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        return row[0] if row else None

    def update_password_hash(self, username: str, pw_hash: str) -> None:
        with self._conn:
            self._conn.execute(
                "UPDATE users SET pw_hash = ? WHERE username = ?", (pw_hash, username)
            )

    # --- salons & messages --------------------------------------------------------------
    def ensure_room(self, name: str, owner: str, now: float) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO rooms (name, owner, created_at) VALUES (?, ?, ?)",
                (name, owner, now),
            )

    def list_rooms(self) -> list[str]:
        rows = self._conn.execute("SELECT name FROM rooms ORDER BY name").fetchall()
        return [r[0] for r in rows]

    def add_message(self, room: str, sender: str, text: str, ts: float) -> int:
        with self._conn:
            cur = self._conn.execute(
                "INSERT INTO messages (room, sender, text, ts) VALUES (?, ?, ?, ?)",
                (room, sender, text, ts),
            )
        return int(cur.lastrowid or 0)

    def history(self, room: str, limit: int) -> list[dict]:
        rows = self._conn.execute(
            "SELECT sender, text, ts FROM messages WHERE room = ? ORDER BY id DESC LIMIT ?",
            (room, limit),
        ).fetchall()
        return [{"from": s, "text": t, "ts": ts} for s, t, ts in reversed(rows)]
