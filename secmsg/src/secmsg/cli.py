"""Point d'entrée : `secmsg server | client | gen-cert`."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from secmsg import __version__, tlsutil
from secmsg.config import Config


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secmsg", description="Messagerie multipoints sécurisée")
    p.add_argument("--version", action="version", version=f"secmsg {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("server", help="lancer le serveur")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.add_argument("--db")
    s.add_argument("--cert")
    s.add_argument("--key")

    c = sub.add_parser("client", help="lancer le client console")
    c.add_argument("--host", default="localhost")
    c.add_argument("--port", type=int, default=8443)
    c.add_argument("--cafile", default="data/server.crt", help="certificat du serveur (épinglé)")

    g = sub.add_parser("gen-cert", help="générer un certificat auto-signé")
    g.add_argument("--cert", default="data/server.crt")
    g.add_argument("--key", default="data/server.key")
    g.add_argument("--hostname", action="append", help="nom DNS supplémentaire (répétable)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "gen-cert":
        hosts = ("localhost", *(args.hostname or ()))
        tlsutil.generate_self_signed(args.cert, args.key, hostnames=hosts)
        print(f"Certificat : {args.cert}\nClé privée (0600) : {args.key}")
        return 0

    if args.command == "server":
        from secmsg.server import serve_forever

        cfg = Config.from_env()
        overrides = {
            "host": args.host,
            "port": args.port,
            "db_path": args.db,
            "cert_path": args.cert,
            "key_path": args.key,
        }
        for attr, value in overrides.items():
            if value is not None:
                setattr(cfg, attr, value)
        logging.basicConfig(
            level=cfg.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s"
        )
        try:
            asyncio.run(serve_forever(cfg))
        except KeyboardInterrupt:
            pass
        return 0

    from secmsg.interactive import run

    try:
        asyncio.run(run(args.host, args.port, args.cafile))
    except (OSError, ConnectionError) as exc:
        print(f"Connexion impossible : {exc}", file=sys.stderr)
        return 1
    return 0
