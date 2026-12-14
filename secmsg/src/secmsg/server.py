"""Serveur de messagerie : TLS 1.3, authentification, salons, journal d'audit."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path

from secmsg import protocol, tlsutil
from secmsg.config import Config
from secmsg.errors import CommandError, SecmsgError, ValidationError
from secmsg.security import LoginThrottle, PasswordService, TokenBucket
from secmsg.storage import Storage, UserExistsError
from secmsg.validation import (
    PASSWORD_MAX,
    validate_limit,
    validate_password,
    validate_room,
    validate_text,
    validate_username,
)

log = logging.getLogger("secmsg.server")


def _clean(value: object) -> str:
    """Neutralise l'injection de logs : caractères non imprimables remplacés, longueur bornée."""
    return "".join(c if c.isprintable() else "?" for c in str(value))[:100]


def audit(event: str, **fields: object) -> None:
    """Journal d'audit structuré. Ne reçoit JAMAIS de mot de passe ni de contenu de message."""
    extra = " ".join(f"{k}={_clean(v)}" for k, v in fields.items())
    log.info("event=%s %s", event, extra)


@dataclass(eq=False)  # identité par objet : hachable, utilisable dans un set
class Session:
    writer: asyncio.StreamWriter
    peer: str
    bucket: TokenBucket
    username: str | None = None
    rooms: set[str] = field(default_factory=set)
    closed: bool = False


class ChatServer:
    def __init__(
        self,
        config: Config,
        storage: Storage,
        passwords: PasswordService | None = None,
        ip_throttle: LoginThrottle | None = None,
        user_throttle: LoginThrottle | None = None,
    ) -> None:
        self.config = config
        self.storage = storage
        self.passwords = passwords or PasswordService()
        # Deux verrous séparés, pour qu'un tiers qui ne connaît pas le mot de passe d'un
        # compte ne puisse pas le verrouiller à sa place : le verrou par IP (seuil bas)
        # arrête l'attaquant bien avant que le verrou par compte (seuil haut) ne se
        # déclenche. Voir docs/SECURITY.md §5 (auto-pentest du 2026-12-14).
        self.ip_throttle = ip_throttle or LoginThrottle(config.max_failures, config.lock_seconds)
        self.user_throttle = user_throttle or LoginThrottle(
            config.user_max_failures, config.lock_seconds
        )
        self.rooms: dict[str, set[Session]] = {}
        self.active = 0
        self._server: asyncio.AbstractServer | None = None

    # --- cycle de vie ---------------------------------------------------------------------
    async def start(self) -> asyncio.AbstractServer:
        cfg = self.config
        cfg.ensure_dirs()
        if not (Path(cfg.cert_path).exists() and Path(cfg.key_path).exists()):
            log.warning("Certificat absent : génération d'un certificat auto-signé (usage labo)")
            tlsutil.generate_self_signed(cfg.cert_path, cfg.key_path)
        ctx = tlsutil.server_context(cfg.cert_path, cfg.key_path)
        self._server = await asyncio.start_server(
            self._handle,
            cfg.host,
            cfg.port,
            ssl=ctx,
            limit=protocol.MAX_LINE * 2,
            ssl_handshake_timeout=10,
        )
        audit("server_start", host=cfg.host, port=self.port)
        return self._server

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("serveur non démarré")
        return self._server.sockets[0].getsockname()[1]

    async def serve(self) -> None:
        if self._server is None:
            raise RuntimeError("serveur non démarré")
        await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    # --- envoi ----------------------------------------------------------------------------
    async def _send(self, session: Session, obj: dict) -> None:
        if session.closed:
            return
        try:
            session.writer.write(protocol.encode(obj))
            await asyncio.wait_for(session.writer.drain(), timeout=5)
        except (OSError, asyncio.TimeoutError):
            session.closed = True  # client lent ou déconnecté : on le laisse tomber

    async def _broadcast(self, room: str, obj: dict, exclude: Session | None = None) -> None:
        targets = [s for s in list(self.rooms.get(room, ())) if s is not exclude]
        await asyncio.gather(*(self._send(s, obj) for s in targets))

    # --- boucle de connexion --------------------------------------------------------------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peername = writer.get_extra_info("peername")
        peer = peername[0] if peername else "unknown"
        cfg = self.config
        session = Session(writer, peer, TokenBucket(cfg.msg_rate, cfg.msg_burst))
        if self.active >= cfg.max_connections:
            await self._send(session, _err("server_busy", "Serveur saturé"))
            writer.close()
            audit("connection_refused", peer=peer, reason="max_connections")
            return
        self.active += 1
        audit("connect", peer=peer)
        try:
            while not session.closed:
                try:
                    line = await asyncio.wait_for(reader.readline(), cfg.idle_timeout)
                except asyncio.TimeoutError:
                    await self._send(session, _err("timeout", "Inactivité : déconnexion"))
                    break
                except (ValueError, asyncio.LimitOverrunError):
                    await self._send(session, _err("too_large", "Message trop volumineux"))
                    break
                except (OSError, asyncio.IncompleteReadError):
                    break
                if not line:
                    break
                try:
                    msg = protocol.decode(line)
                    if msg["type"] == "quit":
                        break
                    await self._dispatch(session, msg)
                except SecmsgError as exc:
                    await self._send(session, _err(exc.code, exc.message, **exc.extra))
                except Exception:  # noqa: BLE001 - dernier filet de sécurité, aucun détail au client
                    log.exception("Erreur interne (peer=%s)", _clean(peer))
                    await self._send(session, _err("internal", "Erreur interne"))
        finally:
            await self._cleanup(session)

    async def _cleanup(self, session: Session) -> None:
        for room in list(session.rooms):
            await self._leave_room(session, room)
        session.closed = True
        try:
            session.writer.close()
            await session.writer.wait_closed()
        except (OSError, asyncio.TimeoutError):
            pass
        self.active -= 1
        audit("disconnect", peer=session.peer, user=session.username or "-")

    async def _dispatch(self, session: Session, msg: dict) -> None:
        kind = msg["type"]
        if kind in ("register", "login"):
            handler = self._cmd_register if kind == "register" else self._cmd_login
            await handler(session, msg)
            return
        if session.username is None:
            raise CommandError("auth_required", "Authentification requise")
        handlers = {
            "join": self._cmd_join,
            "leave": self._cmd_leave,
            "msg": self._cmd_msg,
            "history": self._cmd_history,
            "rooms": self._cmd_rooms,
        }
        await handlers[kind](session, msg)

    # --- commandes ------------------------------------------------------------------------
    async def _cmd_register(self, s: Session, m: dict) -> None:
        if s.username:
            raise CommandError("already_logged_in", "Déjà connecté")
        username = validate_username(m.get("username"))
        password = validate_password(m.get("password"), username)
        pw_hash = await asyncio.to_thread(self.passwords.hash, password)
        try:
            self.storage.create_user(username, pw_hash, time.time())
            audit("register", user=username, peer=s.peer)
        except UserExistsError:
            # Réponse générique : ne révèle pas si le nom existait déjà, pour empêcher
            # l'énumération de comptes via /register (voir docs/SECURITY.md §5). Le
            # détail reste dans le journal serveur, jamais dans la réponse au client.
            audit("register_failed", user=username, peer=s.peer, reason="exists")
        await self._send(s, {"type": "ok", "action": "register"})

    async def _cmd_login(self, s: Session, m: dict) -> None:
        if s.username:
            raise CommandError("already_logged_in", "Déjà connecté")
        invalid = CommandError("invalid_credentials", "Identifiants invalides")
        raw_user, password = m.get("username"), m.get("password")
        try:
            username = validate_username(raw_user)
        except ValidationError:
            raise invalid from None  # ne révèle pas la raison
        if not isinstance(password, str) or len(password) > PASSWORD_MAX:
            raise invalid
        ip_key, user_key = f"ip:{s.peer}", f"user:{username}"
        wait = max(self.ip_throttle.retry_after(ip_key), self.user_throttle.retry_after(user_key))
        if wait > 0:
            audit("login_blocked", user=username, peer=s.peer)
            raise CommandError(
                "too_many_attempts",
                "Trop de tentatives, réessayez plus tard",
                retry_after=int(wait) + 1,
            )
        stored = self.storage.get_password_hash(username)
        ok = await asyncio.to_thread(self.passwords.verify, stored, password)
        if not ok:
            # Le verrou IP (seuil bas) arrête un attaquant isolé bien avant que le verrou
            # par compte (seuil haut) ne se déclenche : un tiers qui ne connaît pas le mot
            # de passe de quelqu'un d'autre ne peut donc plus verrouiller son compte à sa
            # place en quelques tentatives.
            self.ip_throttle.record_failure(ip_key)
            self.user_throttle.record_failure(user_key)
            audit("login_failed", user=username, peer=s.peer)
            raise invalid
        self.ip_throttle.record_success(ip_key)
        self.user_throttle.record_success(user_key)
        s.username = username
        audit("login", user=username, peer=s.peer)
        await self._send(s, {"type": "ok", "action": "login", "username": username})

    async def _cmd_join(self, s: Session, m: dict) -> None:
        room = validate_room(m.get("room"))
        if room in s.rooms:
            raise CommandError("already_member", "Déjà dans ce salon")
        if len(s.rooms) >= self.config.max_rooms_per_user:
            raise CommandError("too_many_rooms", "Limite de salons atteinte")
        user = _require_user(s)
        self.storage.ensure_room(room, user, time.time())
        self.rooms.setdefault(room, set()).add(s)
        s.rooms.add(room)
        audit("join", user=s.username, room=room)
        await self._broadcast(
            room, {"type": "event", "event": "join", "room": room, "user": s.username}, exclude=s
        )
        members = sorted(x.username for x in self.rooms[room] if x.username)
        history = self.storage.history(room, self.config.history_on_join)
        await self._send(
            s,
            {"type": "ok", "action": "join", "room": room, "members": members, "history": history},
        )

    async def _leave_room(self, s: Session, room: str) -> None:
        s.rooms.discard(room)
        members = self.rooms.get(room)
        if members is not None:
            members.discard(s)
            if not members:
                del self.rooms[room]
        await self._broadcast(
            room, {"type": "event", "event": "leave", "room": room, "user": s.username}
        )

    async def _cmd_leave(self, s: Session, m: dict) -> None:
        room = validate_room(m.get("room"))
        if room not in s.rooms:
            raise CommandError("not_member", "Vous n'êtes pas dans ce salon")
        await self._leave_room(s, room)
        audit("leave", user=s.username, room=room)
        await self._send(s, {"type": "ok", "action": "leave", "room": room})

    async def _cmd_msg(self, s: Session, m: dict) -> None:
        room = validate_room(m.get("room"))
        text = validate_text(m.get("text"))
        if room not in s.rooms:  # contrôle d'autorisation : seuls les membres écrivent
            raise CommandError("not_member", "Vous n'êtes pas dans ce salon")
        if not s.bucket.allow():
            audit("rate_limited", user=s.username, peer=s.peer)
            raise CommandError("rate_limited", "Trop de messages, ralentissez")
        user = _require_user(s)
        ts = time.time()
        self.storage.add_message(room, user, text, ts)
        out = {"type": "message", "room": room, "from": user, "text": text, "ts": ts}
        await self._broadcast(room, out)

    async def _cmd_history(self, s: Session, m: dict) -> None:
        room = validate_room(m.get("room"))
        limit = validate_limit(m.get("limit"))
        if room not in s.rooms:  # l'historique n'est lisible que par les membres
            raise CommandError("not_member", "Vous n'êtes pas dans ce salon")
        await self._send(
            s,
            {
                "type": "ok",
                "action": "history",
                "room": room,
                "history": self.storage.history(room, limit),
            },
        )

    async def _cmd_rooms(self, s: Session, m: dict) -> None:
        listing = [
            {"name": r, "online": len(self.rooms.get(r, ()))} for r in self.storage.list_rooms()
        ]
        await self._send(s, {"type": "ok", "action": "rooms", "rooms": listing})


def _require_user(s: Session) -> str:
    if s.username is None:
        raise CommandError("auth_required", "Authentification requise")
    return s.username


def _err(code: str, message: str, **extra: object) -> dict:
    return {"type": "error", "code": code, "message": message, **extra}


async def serve_forever(config: Config) -> None:
    storage = Storage(config.db_path)
    server = ChatServer(config, storage)
    await server.start()
    try:
        await server.serve()
    finally:
        await server.stop()
        storage.close()
