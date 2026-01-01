# MIT License © 2025 Motohiro Suzuki
"""
protocol/handshake.py

Stage153: Minimal deterministic handshake that ALWAYS returns:
  (session_id: int, key_material: dict)

Why this exists:
- Stage153 では「handshakeが鍵素材を返す」ことが必須。
- これが None だと session.py の _to_key_material() で落ちる:
    RuntimeError: unsupported key material type: NoneType

This handshake does:
- Client -> Server : CHLO + client_nonce(32)
- Server -> Client : SHLO + server_nonce(32) + session_id(u64 big endian)
- Both sides derive the same IKM:
    ikm = SHA256( b"QSP153" || client_nonce || server_nonce )
  and return key_material as dict:
    {"kem": ikm, "qkd": b"", "ikm": ikm, "transcript": ...}

Notes:
- ここでは「PQC/KEM/QKD」の実装はまだ入れず、Stage153 の要件
  (鍵素材が必ず返る・両者で一致する) を先に満たす。
- 既存の自動探索に合わせて、以下の関数名エイリアスも用意:
    client_handshake / run_client_handshake / handshake_client
    server_handshake / run_server_handshake / handshake_server
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from typing import Any, Dict, Optional, Tuple, Union

from transport.message_frame import MessageFrame, FT_HANDSHAKE

# -----------------------------
# Constants / wire format
# -----------------------------

_CHLO = b"CHLO"  # client hello
_SHLO = b"SHLO"  # server hello
_NONCE_LEN = 32
_SID_LEN = 8  # u64


# -----------------------------
# HKDF (SHA-256) small impl
# -----------------------------

def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if length <= 0:
        raise ValueError("length must be > 0")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    t = b""
    okm = b""
    c = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        okm += t
        c += 1
        if c > 255:
            raise ValueError("hkdf length too large")
    return okm[:length]


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# -----------------------------
# IO adapter
# -----------------------------

class _IO:
    """
    Normalizes IO so we can call:
      await io.write_frame(frame)
      frame = await io.read_frame()
    """

    def __init__(self, io: Any):
        self._io = io

        wf = getattr(io, "write_frame", None)
        rf = getattr(io, "read_frame", None)
        if callable(wf) and callable(rf):
            self.write_frame = wf
            self.read_frame = rf
            return

        # fallback: if passed (reader, writer) pair style
        reader = getattr(io, "reader", None)
        writer = getattr(io, "writer", None)
        if reader is not None and writer is not None:
            # We require MessageFrame.read_from / to_bytes
            async def _read_frame() -> Optional[MessageFrame]:
                return await MessageFrame.read_from(reader)

            async def _write_frame(frame: MessageFrame) -> None:
                writer.write(frame.to_bytes())
                await writer.drain()

            self.read_frame = _read_frame
            self.write_frame = _write_frame
            return

        raise TypeError(
            "io must provide (read_frame, write_frame) coroutines "
            "or have .reader/.writer asyncio streams"
        )

    async def read_frame(self) -> Optional[MessageFrame]:  # pragma: no cover
        raise NotImplementedError

    async def write_frame(self, frame: MessageFrame) -> None:  # pragma: no cover
        raise NotImplementedError


# -----------------------------
# Handshake core
# -----------------------------

def _pack_chlo(client_nonce: bytes) -> bytes:
    if not isinstance(client_nonce, (bytes, bytearray)) or len(client_nonce) != _NONCE_LEN:
        raise ValueError("client_nonce must be 32 bytes")
    return _CHLO + bytes(client_nonce)


def _pack_shlo(server_nonce: bytes, session_id: int) -> bytes:
    if not isinstance(server_nonce, (bytes, bytearray)) or len(server_nonce) != _NONCE_LEN:
        raise ValueError("server_nonce must be 32 bytes")
    if not isinstance(session_id, int) or not (0 <= session_id < (1 << 64)):
        raise ValueError("session_id must be u64 int")
    return _SHLO + bytes(server_nonce) + struct.pack(">Q", session_id)


def _unpack_chlo(payload: bytes) -> bytes:
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    payload = bytes(payload)
    if len(payload) != 4 + _NONCE_LEN or payload[:4] != _CHLO:
        raise ValueError("invalid CHLO payload")
    return payload[4:]


def _unpack_shlo(payload: bytes) -> Tuple[bytes, int]:
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    payload = bytes(payload)
    if len(payload) != 4 + _NONCE_LEN + _SID_LEN or payload[:4] != _SHLO:
        raise ValueError("invalid SHLO payload")
    server_nonce = payload[4 : 4 + _NONCE_LEN]
    (sid,) = struct.unpack(">Q", payload[4 + _NONCE_LEN : 4 + _NONCE_LEN + _SID_LEN])
    return server_nonce, sid


def _derive_ikm(client_nonce: bytes, server_nonce: bytes) -> Tuple[bytes, bytes]:
    """
    Returns (ikm, transcript).
    We keep this deterministic and symmetric for Stage153.

    ikm_base = SHA256("QSP153" || client_nonce || server_nonce)
    transcript = CHLO||client_nonce || SHLO||server_nonce||sid (sidは後で加える)
    """
    ikm_base = _sha256(b"QSP153" + client_nonce + server_nonce)
    # Final IKM uses HKDF for clean domain separation
    ikm = _hkdf_sha256(
        ikm=ikm_base,
        salt=_sha256(b"QSP153-salt"),
        info=b"qsp-stage153-handshake-ikm",
        length=32,
    )
    transcript = b"QSP153" + client_nonce + server_nonce
    return ikm, transcript


def _key_material_dict(ikm: bytes, transcript: bytes) -> Dict[str, bytes]:
    """
    session.py 側の _to_key_material() が受け取れるよう、dict で返す。
    多くの実装で 'kem' / 'qkd' / 'ikm' のいずれかを見て KeyMaterial を作る想定。

    - kem: Stage153 では「共有鍵素材」の代表として入れる
    - qkd: まだ無し (空)
    - ikm: 合成前素材としても同値で入れる
    - transcript: 将来の exporter / binder 用
    """
    if not isinstance(ikm, (bytes, bytearray)):
        raise TypeError("ikm must be bytes")
    ikm_b = bytes(ikm)
    return {
        "kem": ikm_b,
        "qkd": b"",
        "ikm": ikm_b,
        "transcript": bytes(transcript),
    }


async def client_handshake(io: Any, *args: Any, **kwargs: Any) -> Tuple[int, Dict[str, bytes]]:
    """
    Client side handshake.

    Accepts any extra args/kwargs to be compatible with various callers.
    Returns: (session_id, key_material_dict)
    """
    aio = _IO(io)

    # 1) send CHLO
    client_nonce = os.urandom(_NONCE_LEN)
    chlo = _pack_chlo(client_nonce)
    await aio.write_frame(
        MessageFrame(
            frame_type=FT_HANDSHAKE,
            flags=0,
            session_id=0,
            epoch=0,
            seq=0,
            payload=chlo,
        )
    )

    # 2) recv SHLO
    fr = await aio.read_frame()
    if fr is None:
        raise RuntimeError("handshake: no response frame from server")
    if getattr(fr, "frame_type", None) != FT_HANDSHAKE:
        raise RuntimeError(f"handshake: expected FT_HANDSHAKE, got {getattr(fr, 'frame_type', None)}")

    server_nonce, sid = _unpack_shlo(getattr(fr, "payload", b""))
    ikm, transcript = _derive_ikm(client_nonce, server_nonce)

    # bind sid into transcript (so it’s unique per session)
    transcript2 = transcript + struct.pack(">Q", sid)
    km = _key_material_dict(ikm, transcript2)
    return sid, km


async def server_handshake(io: Any, *args: Any, **kwargs: Any) -> Tuple[int, Dict[str, bytes]]:
    """
    Server side handshake.

    Accepts any extra args/kwargs to be compatible with various callers.
    Returns: (session_id, key_material_dict)
    """
    aio = _IO(io)

    # 1) recv CHLO
    fr = await aio.read_frame()
    if fr is None:
        raise RuntimeError("handshake: no CHLO from client")
    if getattr(fr, "frame_type", None) != FT_HANDSHAKE:
        raise RuntimeError(f"handshake: expected FT_HANDSHAKE, got {getattr(fr, 'frame_type', None)}")

    client_nonce = _unpack_chlo(getattr(fr, "payload", b""))

    # 2) send SHLO
    server_nonce = os.urandom(_NONCE_LEN)
    sid = int.from_bytes(os.urandom(8), "big")  # u64 random
    shlo = _pack_shlo(server_nonce, sid)

    await aio.write_frame(
        MessageFrame(
            frame_type=FT_HANDSHAKE,
            flags=0,
            session_id=sid,
            epoch=0,
            seq=0,
            payload=shlo,
        )
    )

    ikm, transcript = _derive_ikm(client_nonce, server_nonce)
    transcript2 = transcript + struct.pack(">Q", sid)
    km = _key_material_dict(ikm, transcript2)
    return sid, km


# -----------------------------
# Aliases for auto-discovery
# -----------------------------
# あなたのログ上、探索候補がこれらでした:
# server: ['server_handshake', 'run_server_handshake', 'handshake_server']
# client: ['client_handshake', 'run_client_handshake', 'handshake_client']

run_client_handshake = client_handshake
handshake_client = client_handshake

run_server_handshake = server_handshake
handshake_server = server_handshake
