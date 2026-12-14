"""Configuration du serveur. Aucun secret en dur (environnement ou arguments)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Config:
    host: str = "127.0.0.1"  # par défaut : local uniquement (secure by default)
    port: int = 8443
    db_path: str = "data/secmsg.db"
    cert_path: str = "data/server.crt"
    key_path: str = "data/server.key"
    max_connections: int = 100
    idle_timeout: float = 300.0
    max_rooms_per_user: int = 10
    msg_rate: float = 5.0  # messages / seconde (régime établi)
    msg_burst: int = 10
    history_on_join: int = 20
    max_failures: int = 5  # verrou par IP : seuil bas, bloque vite une attaque depuis 1 source
    user_max_failures: int = 20  # verrou par compte : seuil haut, un tiers ne verrouille pas
    lock_seconds: float = 60.0  # durée du verrou, IP comme compte
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> Config:
        base = cls()
        env = os.environ.get
        return cls(
            host=env("SECMSG_HOST", base.host),
            port=int(env("SECMSG_PORT", str(base.port))),
            db_path=env("SECMSG_DB", base.db_path),
            cert_path=env("SECMSG_CERT", base.cert_path),
            key_path=env("SECMSG_KEY", base.key_path),
            log_level=env("SECMSG_LOG_LEVEL", base.log_level).upper(),
        )

    def ensure_dirs(self) -> None:
        for p in (self.db_path, self.cert_path, self.key_path):
            if p != ":memory:":
                Path(p).parent.mkdir(parents=True, exist_ok=True)
