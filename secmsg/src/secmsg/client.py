"""Bibliothèque cliente asynchrone (utilisée par l'interface console et par les tests)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from secmsg import protocol, tlsutil


class ChatClient:
    def __init__(self, host: str, port: int, cafile: str | Path) -> None:
        self.host, self.port, self.cafile = host, port, cafile
        self.events: asyncio.Queue[dict] = asyncio.Queue()  # messages/événements poussés
        self._responses: asyncio.Queue[dict | None] = asyncio.Queue()  # ok / error
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._task: asyncio.Task | None = None

    async def connect(self) -> None:
        ctx = tlsutil.client_context(self.cafile)
        self._reader, self._writer = await asyncio.open_connection(
            self.host, self.port, ssl=ctx, limit=protocol.MAX_LINE * 2
        )
        self._task = asyncio.create_task(self._read_loop())

    async def _read_loop(self) -> None:
        reader = self._reader
        if reader is None:
            return
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("type") in ("ok", "error"):
                    await self._responses.put(msg)
                else:
                    await self.events.put(msg)
        except (OSError, ValueError):
            pass
        finally:
            await self._responses.put(None)  # signale la fermeture
            await self.events.put({"type": "closed"})

    async def send_raw(self, data: bytes) -> None:
        if self._writer is None:
            raise ConnectionError("non connecté")
        self._writer.write(data)
        await self._writer.drain()

    async def request(self, obj: dict, timeout: float = 10.0) -> dict:
        """Envoie une commande et renvoie la réponse (ok/error). Lève ConnectionError si fermé."""
        await self.send_raw(protocol.encode(obj))
        resp = await asyncio.wait_for(self._responses.get(), timeout)
        if resp is None:
            raise ConnectionError("connexion fermée par le serveur")
        return resp

    async def next_response(self, timeout: float = 10.0) -> dict | None:
        return await asyncio.wait_for(self._responses.get(), timeout)

    async def next_event(self, timeout: float = 5.0) -> dict:
        return await asyncio.wait_for(self.events.get(), timeout)

    # raccourcis
    async def register(self, username: str, password: str) -> dict:
        return await self.request({"type": "register", "username": username, "password": password})

    async def login(self, username: str, password: str) -> dict:
        return await self.request({"type": "login", "username": username, "password": password})

    async def join(self, room: str) -> dict:
        return await self.request({"type": "join", "room": room})

    async def say(self, room: str, text: str) -> None:
        await self.send_raw(protocol.encode({"type": "msg", "room": room, "text": text}))

    async def close(self) -> None:
        if self._writer:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except OSError:
                pass
        if self._task:
            await asyncio.gather(self._task, return_exceptions=True)
