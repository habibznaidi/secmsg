"""Protocole applicatif : un objet JSON par ligne (UTF-8, terminé par \\n), taille bornée."""

from __future__ import annotations

import json

from secmsg.errors import ProtocolError

MAX_LINE = 4096
REQUEST_TYPES = frozenset({"register", "login", "join", "leave", "msg", "history", "rooms", "quit"})


def encode(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("ascii") + b"\n"


def decode(line: bytes) -> dict:
    if len(line) > MAX_LINE:
        raise ProtocolError("too_large", "Message trop volumineux")
    try:
        obj = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("bad_json", "JSON invalide") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("bad_json", "Un objet JSON est attendu")
    kind = obj.get("type")
    if not isinstance(kind, str) or kind not in REQUEST_TYPES:
        raise ProtocolError("unknown_type", "Type de commande inconnu")
    return obj
