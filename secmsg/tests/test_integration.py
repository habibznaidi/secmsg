"""Tests d'intégration et de sécurité : vrai serveur TLS, vrais clients, sur 127.0.0.1."""

import asyncio
import logging
import socket
import ssl

import pytest

from secmsg import protocol
from secmsg.client import ChatClient
from secmsg.config import Config
from secmsg.errors import CommandError
from secmsg.security import PasswordService, TokenBucket, make_hasher
from secmsg.server import ChatServer, Session
from secmsg.storage import Storage

PWD_A = "correct horse staple"
PWD_B = "another long passphrase"


@pytest.fixture
async def env(tmp_path):
    cfg = Config(
        port=0,
        db_path=str(tmp_path / "db.sqlite"),
        cert_path=str(tmp_path / "s.crt"),
        key_path=str(tmp_path / "s.key"),
        msg_rate=1000.0,
        msg_burst=1000,
        idle_timeout=30,
    )
    storage = Storage(cfg.db_path)
    server = ChatServer(cfg, storage, PasswordService(make_hasher(fast=True)))
    await server.start()
    clients: list[ChatClient] = []

    class Env:
        pass

    e = Env()
    e.cfg, e.server, e.storage = cfg, server, storage

    async def new_client() -> ChatClient:
        c = ChatClient("localhost", server.port, cfg.cert_path)
        await c.connect()
        clients.append(c)
        return c

    async def user(name: str, pwd: str) -> ChatClient:
        c = await new_client()
        assert (await c.register(name, pwd))["type"] == "ok"
        assert (await c.login(name, pwd))["type"] == "ok"
        return c

    e.new_client, e.user = new_client, user
    yield e
    for c in clients:
        await c.close()
    await server.stop()
    storage.close()


# --- fonctionnel -------------------------------------------------------------------------
async def test_two_users_exchange_messages(env):
    a, b = await env.user("alice", PWD_A), await env.user("bob", PWD_B)
    assert (await a.join("general"))["members"] == ["alice"]
    resp = await b.join("general")
    assert resp["members"] == ["alice", "bob"]
    assert (await a.next_event())["event"] == "join"
    await a.say("general", "salut bob")
    for c in (a, b):  # l'émetteur reçoit aussi son message
        ev = await c.next_event()
        assert (ev["from"], ev["text"], ev["room"]) == ("alice", "salut bob", "general")


async def test_history_returned_on_join_and_on_demand(env):
    a = await env.user("alice", PWD_A)
    await a.join("general")
    await a.say("general", "premier")
    await a.next_event()
    b = await env.user("bob", PWD_B)
    joined = await b.join("general")
    assert [m["text"] for m in joined["history"]] == ["premier"]
    hist = await b.request({"type": "history", "room": "general", "limit": 5})
    assert hist["history"][0]["from"] == "alice"


async def test_rooms_listing_and_leave_notifies_others(env):
    a, b = await env.user("alice", PWD_A), await env.user("bob", PWD_B)
    await a.join("general")
    await b.join("general")
    await a.next_event()
    rooms = await a.request({"type": "rooms"})
    assert rooms["rooms"] == [{"name": "general", "online": 2}]
    assert (await b.request({"type": "leave", "room": "general"}))["type"] == "ok"
    assert (await a.next_event()) == {
        "type": "event",
        "event": "leave",
        "room": "general",
        "user": "bob",
    }


async def test_disconnect_notifies_room(env):
    a, b = await env.user("alice", PWD_A), await env.user("bob", PWD_B)
    await a.join("general")
    await b.join("general")
    await a.next_event()
    await b.close()
    assert (await a.next_event())["event"] == "leave"


async def test_duplicate_username_rejected(env):
    """register renvoie 'ok' que le nom soit pris ou non (anti-énumération) ; aucun second
    compte n'est créé pour autant : le mot de passe d'origine reste le seul valide."""
    await env.user("alice", PWD_A)
    c = await env.new_client()
    resp = await c.register("ALICE", PWD_B)  # casse ignorée : même compte qu'"alice"
    assert resp["type"] == "ok"
    assert (await c.login("alice", PWD_A))["type"] == "ok"  # le vrai mot de passe marche
    d = await env.new_client()
    assert (await d.login("alice", PWD_B))["code"] == "invalid_credentials"  # pas écrasé


async def test_weak_password_rejected_at_registration(env):
    c = await env.new_client()
    assert (await c.register("alice", "short"))["code"] == "weak_password"


async def test_unknown_message_type_and_bad_json_keep_connection_alive(env):
    c = await env.new_client()
    await c.send_raw(b"{not json}\n")
    assert (await c.next_response())["code"] == "bad_json"
    assert (await c.request({"type": "sudo"}))["code"] == "unknown_type"
    assert (await c.register("alice", PWD_A))["type"] == "ok"  # toujours utilisable


# --- authentification / autorisation -----------------------------------------------------
@pytest.mark.parametrize(
    "cmd",
    [
        {"type": "join", "room": "general"},
        {"type": "msg", "room": "general", "text": "hi"},
        {"type": "history", "room": "general"},
        {"type": "rooms"},
        {"type": "leave", "room": "general"},
    ],
)
async def test_commands_require_authentication(env, cmd):
    c = await env.new_client()
    assert (await c.request(cmd))["code"] == "auth_required"


async def test_login_errors_do_not_reveal_whether_user_exists(env):
    await env.user("alice", PWD_A)
    c = await env.new_client()
    wrong_pwd = await c.login("alice", "totally wrong password")
    unknown = await c.login("ghost", "totally wrong password")
    bad_format = await c.login("' OR 1=1 --", "x")
    assert wrong_pwd == unknown == bad_format
    assert wrong_pwd["code"] == "invalid_credentials"


async def test_bruteforce_lockout_blocks_even_correct_password(env):
    await env.user("alice", PWD_A)
    c = await env.new_client()
    for _ in range(env.cfg.max_failures):
        assert (await c.login("alice", "bad password attempt"))["code"] == "invalid_credentials"
    blocked = await c.login("alice", PWD_A)
    assert blocked["code"] == "too_many_attempts" and blocked["retry_after"] >= 1


def _fake_session(server: ChatServer, peer: str) -> Session:
    """Session de test, sans vraie connexion TCP, pour simuler une IP arbitraire
    (impossible via de vrais clients : tous se connectent depuis 127.0.0.1 en test)."""

    class _FakeWriter:
        def write(self, data: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

    bucket = TokenBucket(server.config.msg_rate, server.config.msg_burst)
    return Session(_FakeWriter(), peer, bucket)


async def test_third_party_cannot_lock_out_a_victims_account(env):
    """Correctif du 2026-12-14 (auto-pentest) : un attaquant qui ne connaît pas le mot de
    passe de la victime ne doit plus pouvoir verrouiller SON compte en échouant depuis SA
    PROPRE adresse IP. Seule l'IP de l'attaquant doit finir verrouillée."""
    await env.user("alice", PWD_A)
    server = env.server
    attacker = _fake_session(server, "203.0.113.9")
    victim = _fake_session(server, "198.51.100.7")

    for _ in range(server.config.max_failures):
        with pytest.raises(CommandError) as exc:
            await server._cmd_login(
                attacker, {"type": "login", "username": "alice", "password": "mot de passe faux"}
            )
        assert exc.value.code == "invalid_credentials"

    with pytest.raises(CommandError) as exc:  # l'IP de l'attaquant est maintenant verrouillée
        await server._cmd_login(
            attacker, {"type": "login", "username": "alice", "password": PWD_A}
        )
    assert exc.value.code == "too_many_attempts"

    # La victime, depuis SA PROPRE IP, se connecte toujours normalement avec le bon mot de
    # passe : son compte n'a pas été verrouillé par l'attaquant.
    await server._cmd_login(victim, {"type": "login", "username": "alice", "password": PWD_A})
    assert victim.username == "alice"


async def test_cannot_login_twice_on_same_connection(env):
    a = await env.user("alice", PWD_A)
    assert (await a.login("alice", PWD_A))["code"] == "already_logged_in"
    assert (await a.register("other", PWD_B))["code"] == "already_logged_in"


async def test_non_member_cannot_write_or_read_history(env):
    a, b = await env.user("alice", PWD_A), await env.user("bob", PWD_B)
    await a.join("secret")
    await a.say("secret", "confidentiel")
    await a.next_event()
    assert (await b.request({"type": "msg", "room": "secret", "text": "intrus"}))[
        "code"
    ] == "not_member"
    assert (await b.request({"type": "history", "room": "secret"}))["code"] == "not_member"


async def test_rooms_are_isolated(env):
    a, b = await env.user("alice", PWD_A), await env.user("bob", PWD_B)
    await a.join("room-a")
    await b.join("room-b")
    await a.say("room-a", "pour les membres de room-a")
    await a.next_event()
    with pytest.raises(asyncio.TimeoutError):
        await b.next_event(timeout=0.5)


async def test_room_limit_per_user(env):
    env.cfg.max_rooms_per_user = 2
    a = await env.user("alice", PWD_A)
    await a.join("r1")
    await a.join("r2")
    assert (await a.join("r3"))["code"] == "too_many_rooms"
    assert (await a.join("r1"))["code"] == "already_member"


# --- validation / injection ----------------------------------------------------------------
@pytest.mark.parametrize(
    "room,text",
    [
        ("general", "a\nb"),
        ("general", "x" * 2001),
        ("GENERAL", "ok"),
        ("../x", "ok"),
        ("general", ""),
    ],
)
async def test_invalid_message_input_rejected(env, room, text):
    a = await env.user("alice", PWD_A)
    await a.join("general")
    resp = await a.request({"type": "msg", "room": room, "text": text})
    assert resp["type"] == "error"


async def test_sql_injection_in_message_is_harmless(env):
    a = await env.user("alice", PWD_A)
    await a.join("general")
    await a.say("general", "'; DROP TABLE users; --")
    assert (await a.next_event())["text"] == "'; DROP TABLE users; --"
    b = await env.new_client()
    assert (await b.login("alice", PWD_A))["type"] == "ok"  # la table users existe toujours


async def test_oversized_line_closes_connection(env):
    c = await env.new_client()
    await c.send_raw(b"x" * (protocol.MAX_LINE * 3) + b"\n")
    assert (await c.next_response())["code"] == "too_large"
    assert await c.next_response() is None  # fermeture


async def test_rate_limit(env):
    env.cfg.msg_burst, env.cfg.msg_rate = 3, 0.001
    a = await env.user("alice", PWD_A)
    await a.join("general")
    for i in range(3):
        await a.say("general", f"m{i}")
        await a.next_event()
    resp = await a.request({"type": "msg", "room": "general", "text": "de trop"})
    assert resp["code"] == "rate_limited"


async def test_connection_limit(env):
    env.server.active = env.cfg.max_connections
    c = ChatClient("localhost", env.server.port, env.cfg.cert_path)
    await c.connect()
    assert (await c.next_response())["code"] == "server_busy"
    await c.close()
    env.server.active = 0


async def test_idle_timeout(env):
    env.cfg.idle_timeout = 0.3
    c = await env.new_client()
    assert (await c.next_response(timeout=3))["code"] == "timeout"


# --- transport -----------------------------------------------------------------------------
async def test_plaintext_connection_gets_nothing(env):
    def probe() -> bytes:
        with socket.create_connection(("127.0.0.1", env.server.port), timeout=3) as s:
            s.sendall(protocol.encode({"type": "login", "username": "alice", "password": "x"}))
            try:
                return s.recv(1024)
            except (ConnectionResetError, TimeoutError):
                return b""

    data = await asyncio.to_thread(probe)
    assert b"ok" not in data and b"invalid_credentials" not in data


async def test_tls12_client_is_refused(env):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(env.cfg.cert_path)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        _, w = await asyncio.open_connection("localhost", env.server.port, ssl=ctx)
        w.close()


async def test_client_rejects_untrusted_certificate(env, tmp_path):
    from secmsg import tlsutil

    other = tmp_path / "other.crt"
    tlsutil.generate_self_signed(other, tmp_path / "other.key")
    c = ChatClient("localhost", env.server.port, other)  # mauvais certificat épinglé
    with pytest.raises(ssl.SSLCertVerificationError):
        await c.connect()


# --- journalisation ------------------------------------------------------------------------
async def test_logs_never_contain_passwords_or_message_content(env, caplog):
    caplog.set_level(logging.DEBUG)
    a = await env.user("alice", PWD_A)
    await a.join("general")
    await a.say("general", "contenu-très-secret")
    await a.next_event()
    bad = await env.new_client()
    await bad.login("alice", "mot-de-passe-erroné-xyz")
    text = caplog.text
    assert "event=login " in text and "event=login_failed" in text
    for secret in (PWD_A, "mot-de-passe-erroné-xyz", "contenu-très-secret"):
        assert secret not in text


async def test_log_injection_is_neutralised(env, caplog):
    from secmsg.server import audit

    caplog.set_level(logging.INFO)
    audit("test", user="evil\nevent=login user=admin")
    assert "\nevent=login user=admin" not in caplog.text
