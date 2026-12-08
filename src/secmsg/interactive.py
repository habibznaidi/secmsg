"""Interface console interactive (testée manuellement, cf. docs/TEST_CASES.md)."""

from __future__ import annotations

import asyncio
import getpass
import time

from secmsg.client import ChatClient

HELP = """Commandes :
  /register <nom>      créer un compte (mot de passe demandé, masqué)
  /login <nom>         se connecter
  /join <salon>        rejoindre un salon (le crée s'il n'existe pas)
  /leave <salon>       quitter un salon
  /use <salon>         choisir le salon courant pour écrire
  /rooms               lister les salons
  /history <salon>     afficher l'historique
  /help, /quit
Tout autre texte est envoyé au salon courant."""


def _fmt_time(ts: float) -> str:
    return time.strftime("%H:%M", time.localtime(ts))


def _show_event(ev: dict) -> None:
    kind = ev.get("type")
    if kind == "message":
        print(f"\r[{ev['room']}] {_fmt_time(ev['ts'])} <{ev['from']}> {ev['text']}")
    elif kind == "event":
        verb = "a rejoint" if ev["event"] == "join" else "a quitté"
        print(f"\r* {ev['user']} {verb} #{ev['room']}")
    elif kind == "closed":
        print("\r* Connexion fermée par le serveur")


def _show_response(resp: dict) -> None:
    if resp["type"] == "error":
        print(f"! {resp['code']}: {resp['message']}")
        return
    action = resp.get("action")
    if action in ("join", "history"):
        for h in resp.get("history", []):
            print(f"  [{resp['room']}] {_fmt_time(h['ts'])} <{h['from']}> {h['text']}")
        if action == "join":
            print(f"* #{resp['room']} — présents : {', '.join(resp['members'])}")
    elif action == "rooms":
        for r in resp["rooms"]:
            print(f"  #{r['name']} ({r['online']} en ligne)")
    else:
        print(f"* ok ({action})")


async def run(host: str, port: int, cafile: str) -> None:
    client = ChatClient(host, port, cafile)
    await client.connect()
    print(f"Connecté (TLS) à {host}:{port}. /help pour l'aide.")
    current: str | None = None

    async def pump() -> None:
        while True:
            ev = await client.events.get()
            _show_event(ev)
            if ev["type"] == "closed":
                return

    pump_task = asyncio.create_task(pump())
    try:
        while not pump_task.done():
            line = (await asyncio.to_thread(input, "> ")).strip()
            if not line:
                continue
            if not line.startswith("/"):
                if current is None:
                    print("! Aucun salon courant : /join <salon>")
                else:
                    await client.say(current, line)
                continue
            cmd, _, arg = line.partition(" ")
            arg = arg.strip()
            if cmd == "/quit":
                break
            if cmd == "/help":
                print(HELP)
            elif cmd in ("/register", "/login") and arg:
                pwd = await asyncio.to_thread(getpass.getpass, "Mot de passe : ")
                resp = await client.request({"type": cmd[1:], "username": arg, "password": pwd})
                _show_response(resp)
            elif cmd == "/join" and arg:
                resp = await client.join(arg)
                _show_response(resp)
                if resp["type"] == "ok":
                    current = arg
            elif cmd == "/use" and arg:
                current = arg
            elif cmd == "/leave" and arg:
                _show_response(await client.request({"type": "leave", "room": arg}))
                if current == arg:
                    current = None
            elif cmd == "/rooms":
                _show_response(await client.request({"type": "rooms"}))
            elif cmd == "/history" and arg:
                _show_response(await client.request({"type": "history", "room": arg}))
            else:
                print("! Commande inconnue ou argument manquant. /help")
    except (EOFError, KeyboardInterrupt, ConnectionError):
        pass
    finally:
        pump_task.cancel()
        await client.close()
