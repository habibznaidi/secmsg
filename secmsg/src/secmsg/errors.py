"""Exceptions métier : chacune porte un code stable et un message sûr (sans détail interne)."""

from __future__ import annotations


class SecmsgError(Exception):
    """Erreur renvoyée au client sous la forme {"type": "error", "code", "message"}."""

    def __init__(self, code: str, message: str, **extra: object) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.extra = extra


class ProtocolError(SecmsgError):
    """Message mal formé (JSON invalide, type inconnu...)."""


class ValidationError(SecmsgError):
    """Entrée utilisateur rejetée par la validation."""


class CommandError(SecmsgError):
    """Commande refusée (non authentifié, non membre, limite atteinte...)."""
