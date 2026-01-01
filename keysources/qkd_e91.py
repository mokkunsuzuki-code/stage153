# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
from keysources.base import KeySource, KeyMaterial


class QKDE91KeySource(KeySource):
    """
    Stage153 stub QKD source.
    Replace with real Qiskit E91 later.
    """
    name = "qkd_e91_stub"

    def provide(self, context: bytes) -> KeyMaterial:
        # Simulate QKD raw key
        raw = os.urandom(32)
        return KeyMaterial(qkd=raw, kem=None)
