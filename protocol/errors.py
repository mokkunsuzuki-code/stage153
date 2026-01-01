# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations


class QSPError(Exception):
    pass


class HandshakeError(QSPError):
    pass


class ProtocolError(QSPError):
    pass
