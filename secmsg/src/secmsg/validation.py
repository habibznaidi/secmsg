"""Validation centralisée de TOUTES les entrées utilisateur (liste blanche, longueurs bornées)."""

from __future__ import annotations

import re
import unicodedata

from secmsg.errors import ValidationError

USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,32}")
ROOM_RE = re.compile(r"[a-z0-9_-]{1,32}")
MAX_TEXT = 2000
PASSWORD_MIN = 12
PASSWORD_MAX = 128  # borne haute : évite un déni de service par hachage de très longs secrets
HISTORY_MAX = 50

# Caractères de contrôle bidirectionnels (usurpation visuelle type "Trojan Source")
_BIDI = {chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))}
_COMMON_PASSWORDS = frozenset(
    {
        "password1234",
        "passw0rd1234",
        "123456789012",
        "qwertyuiop12",
        "azertyuiop12",
        "motdepasse12",
        "administrator",
        "letmein123456",
    }
)


def validate_username(value: object) -> str:
    if not isinstance(value, str) or not USERNAME_RE.fullmatch(value):
        raise ValidationError(
            "invalid_username", "Nom d'utilisateur : 3 à 32 caractères parmi A-Z a-z 0-9 _"
        )
    return value.lower()  # insensible à la casse


def validate_room(value: object) -> str:
    if not isinstance(value, str) or not ROOM_RE.fullmatch(value):
        raise ValidationError("invalid_room", "Salon : 1 à 32 caractères parmi a-z 0-9 _ -")
    return value


def validate_text(value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError("invalid_text", "Le message doit être une chaîne de caractères")
    if not value.strip():
        raise ValidationError("invalid_text", "Message vide")
    if len(value) > MAX_TEXT:
        raise ValidationError("invalid_text", f"Message trop long (max {MAX_TEXT} caractères)")
    for ch in value:
        if unicodedata.category(ch) == "Cc" or ch in _BIDI:
            raise ValidationError("invalid_text", "Caractères de contrôle interdits")
    return value


def validate_password(value: object, username: str | None = None) -> str:
    if not isinstance(value, str):
        raise ValidationError("invalid_password", "Mot de passe invalide")
    if not PASSWORD_MIN <= len(value) <= PASSWORD_MAX:
        raise ValidationError(
            "weak_password",
            f"Mot de passe : entre {PASSWORD_MIN} et {PASSWORD_MAX} caractères",
        )
    low = value.lower()
    if low in _COMMON_PASSWORDS or (username and username.lower() in low):
        raise ValidationError("weak_password", "Mot de passe trop prévisible")
    if len(set(value)) < 5:
        raise ValidationError("weak_password", "Mot de passe pas assez varié")
    return value


def validate_limit(value: object, default: int = 20) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= HISTORY_MAX:
        raise ValidationError(
            "invalid_limit", f"limit doit être un entier entre 1 et {HISTORY_MAX}"
        )
    return value
