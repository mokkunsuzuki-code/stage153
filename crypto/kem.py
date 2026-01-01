# MIT License © 2025 Motohiro Suzuki
"""
Stage152 KEM abstraction (stub for agility boundary).
"""

from __future__ import annotations
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class KemResult:
    shared_secret: bytes
    encapsulated: bytes


class KemBackend:
    name: str

    def encapsulate(self) -> KemResult:
        raise NotImplementedError

    def decapsulate(self, encapsulated: bytes) -> bytes:
        raise NotImplementedError


class _StubKEM(KemBackend):
    def __init__(self, name: str) -> None:
        self.name = name

    def encapsulate(self) -> KemResult:
        ss = os.urandom(32)
        ct = os.urandom(32)
        return KemResult(shared_secret=ss, encapsulated=ct)

    def decapsulate(self, encapsulated: bytes) -> bytes:
        # stub: doesn't use ct
        return os.urandom(32)


def get_kem_backend(name: str) -> KemBackend:
    return _StubKEM(name.strip().lower())
