# MIT License © 2025 Motohiro Suzuki
"""
protocol/session.py

Stage153: Session / ProtocolCore / key derivation glue

このファイルは「Stage153 の AEAD 失敗（decrypt failed / no response frame）」を潰すために、
nonce と (epoch, seq) の扱いを “絶対にズレない” 形に統一します。

重要（Stage153 ルール）
- nonce = f(epoch, seq)
- encrypt/decrypt は必ず同じ nonce を使う
- ただし既存コード側が aead_decrypt() に epoch/seq を渡していないケースがあるため、
  互換のため payload 先頭に nonce を付ける方式も許容（推奨：frame.epoch/frame.seq を渡す）

本ファイルは外部の handshake 実装（protocol/handshake.py 等）を壊さないために、
「関数探索→呼び出し」を維持しつつ、KeyMaterial/Session の整合を強化します。
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional, Sequence, Tuple


# ----------------------------
# Optional dependency (AES-GCM)
# ----------------------------
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
except Exception:  # pragma: no cover
    AESGCM = None  # type: ignore


# ----------------------------
# HKDF (SHA-256)
# ----------------------------
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if not isinstance(ikm, (bytes, bytearray)):
        raise TypeError("ikm must be bytes")
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes")
    if not isinstance(info, (bytes, bytearray)):
        raise TypeError("info must be bytes")
    if not isinstance(length, int) or length <= 0:
        raise ValueError("length must be positive int")

    prk = hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()
    t = b""
    okm = b""
    c = 1
    while len(okm) < length:
        t = hmac.new(prk, t + bytes(info) + bytes([c]), hashlib.sha256).digest()
        okm += t
        c += 1
        if c > 255:
            raise ValueError("hkdf expand overflow")
    return okm[:length]


# ----------------------------
# Key material (compat)
# ----------------------------
@dataclass(frozen=True)
class KeyMaterial:
    """
    ハンドシェイク結果の「鍵素材」を統一的に扱うための入れ物。

    互換対応：
    - .kem を正式フィールドにする（あなたのログ: 'KeyMaterial' has no attribute 'key' -> kem）
    - 旧コード互換のため .key プロパティも提供
    """
    kem: bytes
    qkd: bytes = b""

    @property
    def key(self) -> bytes:
        # 旧コード互換（key と呼ばれていた場合）
        return self.kem


def _coerce_key_material(x: Any) -> KeyMaterial:
    """
    handshake 実装が返す型が環境で揺れても吸収する。

    受け入れる例：
    - KeyMaterial
    - bytes / bytearray（= kem として扱う）
    - dict {"kem":..., "qkd":...} / {"key":...}
    - 任意オブジェクトで .kem / .key を持つ
    """
    if x is None:
        raise RuntimeError("unsupported key material type: NoneType (handshake returned None)")

    if isinstance(x, KeyMaterial):
        return x

    if isinstance(x, (bytes, bytearray)):
        return KeyMaterial(kem=bytes(x), qkd=b"")

    if isinstance(x, dict):
        kem = x.get("kem", None)
        if kem is None:
            kem = x.get("key", None)
        qkd = x.get("qkd", b"")
        if kem is None:
            raise RuntimeError(f"unsupported key material dict (missing 'kem'/'key'): keys={list(x.keys())}")
        if not isinstance(kem, (bytes, bytearray)):
            raise RuntimeError(f"unsupported key material dict kem type: {type(kem).__name__}")
        if not isinstance(qkd, (bytes, bytearray)):
            raise RuntimeError(f"unsupported key material dict qkd type: {type(qkd).__name__}")
        return KeyMaterial(kem=bytes(kem), qkd=bytes(qkd))

    kem_attr = getattr(x, "kem", None)
    if isinstance(kem_attr, (bytes, bytearray)):
        qkd_attr = getattr(x, "qkd", b"")
        if not isinstance(qkd_attr, (bytes, bytearray)):
            qkd_attr = b""
        return KeyMaterial(kem=bytes(kem_attr), qkd=bytes(qkd_attr))

    key_attr = getattr(x, "key", None)
    if isinstance(key_attr, (bytes, bytearray)):
        qkd_attr = getattr(x, "qkd", b"")
        if not isinstance(qkd_attr, (bytes, bytearray)):
            qkd_attr = b""
        return KeyMaterial(kem=bytes(key_attr), qkd=bytes(qkd_attr))

    raise RuntimeError(f"unsupported key material type: {type(x).__name__}")


# ----------------------------
# Protocol configuration
# ----------------------------
@dataclass(frozen=True)
class ProtocolConfig:
    """
    Stage153 protocol-level configuration.

    NOTE:
    - 以前のログで ProtocolConfig(...) に rekey_after などのキーワード差異が出ていたため、
      ここは「存在しても壊れない」よう Optional で受ける想定。
      （run_* 側で不要なら渡さないのが理想）
    """
    suite: Any
    key_len: int = 32
    aead_nonce_len: int = 12
    rekey_after: int = 0  # 0 = disabled


# ----------------------------
# Session (AES-GCM)
# ----------------------------
class Session:
    """
    セッション鍵と AEAD を提供する。

    Stage153 の核心修正：
    - nonce は (epoch, seq) から生成する
    - 互換のため payload 先頭に nonce を付与できる（既存呼び出しが epoch/seq を渡さない場合に備える）
    """
    def __init__(self, key: bytes, *, nonce_len: int = 12, session_id: int = 0) -> None:
        if AESGCM is None:
            raise RuntimeError(
                "cryptography(AESGCM) が利用できません。`pip install cryptography` を確認してください。"
            )
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("session key must be bytes")
        if len(key) not in (16, 24, 32):
            # AES key lengths only
            raise ValueError(f"invalid AES key length: {len(key)} (expected 16/24/32)")
        if not isinstance(nonce_len, int) or nonce_len <= 0:
            raise ValueError("nonce_len must be positive int")

        self._key = bytes(key)
        self._aead = AESGCM(self._key)  # type: ignore[misc]
        self.nonce_len = nonce_len
        self.session_id = int(session_id) & 0xFFFFFFFFFFFFFFFF

        # epoch/seq tracking (for convenience)
        self.epoch: int = 0
        self._tx_seq: int = 0

    def next_seq(self) -> int:
        self._tx_seq = (self._tx_seq + 1) & 0xFFFFFFFF
        return self._tx_seq

    # ---- nonce = f(epoch, seq) ----
    def _nonce_from_epoch_seq(self, epoch: int, seq: int) -> bytes:
        if self.nonce_len != 12:
            # 互換のため 12 を推奨。必要なら拡張可能だが Stage153 は 12 固定が安全。
            pass
        e = int(epoch) & 0xFFFFFFFF
        s = int(seq) & 0xFFFFFFFF
        # 12 bytes: 4 bytes epoch + 8 bytes seq (network order)
        return e.to_bytes(4, "big") + s.to_bytes(8, "big")

    # ---- AEAD API ----
    def aead_encrypt(
        self,
        plaintext: bytes,
        *,
        aad: bytes = b"",
        epoch: Optional[int] = None,
        seq: Optional[int] = None,
        prefix_nonce: bool = True,
    ) -> bytes:
        """
        - 推奨：epoch/seq は MessageFrame の値と一致させる
        - 互換：prefix_nonce=True のとき payload 先頭に nonce を付ける
        """
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes")
        if not isinstance(aad, (bytes, bytearray)):
            raise TypeError("aad must be bytes")

        if epoch is None:
            epoch = self.epoch
        if seq is None:
            seq = self._tx_seq

        nonce = self._nonce_from_epoch_seq(epoch, seq)
        ct = self._aead.encrypt(nonce, bytes(plaintext), bytes(aad))
        return nonce + ct if prefix_nonce else ct

    def aead_decrypt(
        self,
        payload: bytes,
        *,
        aad: bytes = b"",
        epoch: Optional[int] = None,
        seq: Optional[int] = None,
        payload_has_nonce: bool = True,
    ) -> bytes:
        """
        Stage153 本来：
        - epoch/seq を frame から渡し、nonce を復元して decrypt

        互換対応：
        - 既存コードが epoch/seq を渡していない場合でも動くように、
          payload の先頭 nonce を使える（payload_has_nonce=True）
        """
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes")
        if not isinstance(aad, (bytes, bytearray)):
            raise TypeError("aad must be bytes")

        data = bytes(payload)

        # 1) まず epoch/seq が渡っているならそれを最優先（Stage153 正攻法）
        if epoch is not None and seq is not None:
            nonce = self._nonce_from_epoch_seq(epoch, seq)
            ct = data
            # もし payload に nonce が付いているなら剥がして整合チェック
            if payload_has_nonce:
                if len(data) < self.nonce_len:
                    raise ValueError("payload too short (missing nonce)")
                got = data[: self.nonce_len]
                ct = data[self.nonce_len :]
                if got != nonce:
                    # ここがズレていたら設計違反（原因究明が早い）
                    raise RuntimeError(
                        "nonce mismatch: frame(epoch,seq) != payload nonce. "
                        "encrypt/decrypt で epoch/seq が一致していません。"
                    )
            return self._aead.decrypt(nonce, ct, bytes(aad))

        # 2) 互換：epoch/seq が渡っていないなら payload nonce を使う
        if payload_has_nonce:
            if len(data) < self.nonce_len:
                raise ValueError("payload too short (missing nonce)")
            nonce = data[: self.nonce_len]
            ct = data[self.nonce_len :]
            return self._aead.decrypt(nonce, ct, bytes(aad))

        # 3) どちらも無いのは設計上不可能
        raise TypeError(
            "aead_decrypt requires (epoch, seq) or payload nonce prefix. "
            "Stage153 は frame.epoch/frame.seq を渡すのが正解です。"
        )


# ----------------------------
# ProtocolCore (handshake glue)
# ----------------------------
HandshakeFn = Callable[..., Awaitable[Tuple[int, Any]]]


def _find_handshake_fn(mod: Any, candidates: Sequence[str]) -> Optional[HandshakeFn]:
    for name in candidates:
        fn = getattr(mod, name, None)
        if callable(fn):
            return fn  # type: ignore[return-value]
    return None


class ProtocolCore:
    """
    API 層（api/qsp_*_async.py）から呼ばれる「中核」。

    ここでは handshake 実装自体は外部（protocol/handshake.py 等）に任せ、
    返ってきた key material を Stage153 の Session に落とし込む。
    """
    def __init__(self, cfg: ProtocolConfig) -> None:
        if not isinstance(cfg, ProtocolConfig):
            raise TypeError("cfg must be ProtocolConfig")
        self.cfg = cfg
        self.session: Optional[Session] = None

    # ---- key derivation ----
    def _derive_session_key(self, km: KeyMaterial) -> bytes:
        # Stage153: kem(+qkd) を混ぜて key_len を作る
        ikm = km.kem + (km.qkd or b"")
        salt = b"QSP-Stage153"
        info = b"QSP session key"
        return hkdf_sha256(ikm=ikm, salt=salt, info=info, length=self.cfg.key_len)

    def _install_session(self, session_id: int, km_any: Any) -> Session:
        km = _coerce_key_material(km_any)
        key = self._derive_session_key(km)
        sess = Session(key, nonce_len=self.cfg.aead_nonce_len, session_id=session_id)
        self.session = sess
        return sess

    # ---- handshake wrappers ----
    async def client_handshake(self, io: Any) -> Session:
        """
        外部 handshake 実装を呼ぶ（client 側）。
        戻り値は (session_id, key_material) を想定。
        """
        session_id, km = await self._call_handshake(role="client", io=io)
        return self._install_session(session_id, km)

    async def server_handshake(self, io: Any) -> Session:
        """
        外部 handshake 実装を呼ぶ（server 側）。
        """
        session_id, km = await self._call_handshake(role="server", io=io)
        return self._install_session(session_id, km)

    async def _call_handshake(self, *, role: str, io: Any) -> Tuple[int, Any]:
        # handshake モジュールを探す（存在しない場合は明確に落とす）
        try:
            from protocol import handshake as handshake_mod  # type: ignore
        except Exception as e:
            raise RuntimeError(
                "protocol/handshake.py が見つかりません。"
                "Stage153 は handshake 実装が別ファイルです。"
            ) from e

        if role == "client":
            candidates = ("client_handshake", "handshake_client", "run_client_handshake", "client")
        else:
            candidates = ("server_handshake", "handshake_server", "run_server_handshake", "server")

        fn = _find_handshake_fn(handshake_mod, candidates)
        if fn is None:
            raise RuntimeError(
                f"protocol.handshake に {role} 側の関数が見つかりません。"
                f"試行: {list(candidates)}"
            )

        # 互換：handshake 関数の引数形が揺れても渡せるようにする
        # - 以前のログで「unexpected keyword argument 'suite'」が出ているため、
        #   まずは最小（io, role）で試し、次に (io, cfg) などを試す。
        last_err: Optional[Exception] = None
        for call in (
            lambda: fn(io=io, role=role),
            lambda: fn(io=io, cfg=self.cfg, role=role),
            lambda: fn(io=io, suite=self.cfg.suite, role=role),
            lambda: fn(io, role),  # positional fallback
            lambda: fn(io, self.cfg, role),
        ):
            try:
                res = await call()
                # res は (session_id, key_material) を想定
                if not isinstance(res, tuple) or len(res) != 2:
                    raise RuntimeError(
                        f"handshake must return (session_id, key_material), got: {type(res).__name__}"
                    )
                sid, km = res
                if not isinstance(sid, int):
                    # sid が bytes で来る実装もあるので吸収
                    if isinstance(sid, (bytes, bytearray)) and len(sid) <= 8:
                        sid = int.from_bytes(bytes(sid), "big")
                    else:
                        raise RuntimeError(f"invalid session_id type: {type(sid).__name__}")
                return int(sid) & 0xFFFFFFFFFFFFFFFF, km
            except Exception as e:
                last_err = e

        raise RuntimeError(f"handshake call failed ({role}): {last_err}") from last_err


# ----------------------------
# Helpers (optional)
# ----------------------------
def random_session_id() -> int:
    return int.from_bytes(os.urandom(8), "big") & 0xFFFFFFFFFFFFFFFF
