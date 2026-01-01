# MIT License © 2025 Motohiro Suzuki
"""
Stage153: Async QSP client runner (handshake -> secure echo test)

- Stage152/153 ProtocolCore を使用
- AlgorithmSuite による可換設計
- Client handshake -> secure echo test (FT_APP_DATA)
- Stage153: nonce = f(epoch, seq)
  => encrypt/decrypt の呼び出しで epoch/seq を明示し、
     かつ MessageFrame の epoch/seq と一致させること
"""

from __future__ import annotations

import asyncio
from typing import Optional

from protocol.session import ProtocolConfig, ProtocolCore
from crypto.algorithms import AlgorithmSuite
from transport.io_async import AsyncFrameIO
from transport.message_frame import MessageFrame, FT_APP_DATA


def make_algorithm_suite() -> AlgorithmSuite:
    """
    Stage153: Algorithm Agility の正式初期化（client側も明示）
    """
    return AlgorithmSuite(
        supported_sigs=["sphincs+"],
        supported_kems=["kyber"],
        supported_aeads=["aes-gcm"],
    )


def make_protocol_config(suite: AlgorithmSuite) -> ProtocolConfig:
    return ProtocolConfig(
        suite=suite,
        key_len=32,
        aead_nonce_len=12,
    )


async def main(
    host: str = "127.0.0.1",
    port: int = 9000,
    msg: bytes = b"hello stage153",
) -> None:
    suite = make_algorithm_suite()
    protocol_cfg = make_protocol_config(suite)

    reader, writer = await asyncio.open_connection(host, port)
    io = AsyncFrameIO(reader, writer)
    core = ProtocolCore(protocol_cfg)

    try:
        print("[client] starting handshake")
        await core.client_handshake(io)
        sid = core.session.session_id
        print(f"[client] handshake complete sid={sid}")

        # ---- send APP_DATA (secure echo) ----
        out_epoch = core.session.epoch
        out_seq = core.session.next_seq()

        ct = core.session.aead_encrypt(
            msg,
            aad=b"app",
            epoch=out_epoch,
            seq=out_seq,
        )

        req = MessageFrame(
            frame_type=FT_APP_DATA,
            flags=0,
            session_id=sid,
            epoch=out_epoch,
            seq=out_seq,
            payload=ct,
        )
        await io.write_frame(req)

        # ---- receive echo ----
        resp: Optional[MessageFrame] = await io.read_frame()
        if resp is None:
            raise RuntimeError("no response frame from server")

        if resp.frame_type != FT_APP_DATA:
            raise RuntimeError(f"unexpected frame_type={resp.frame_type}")

        if resp.session_id != sid:
            raise RuntimeError("session_id mismatch")

        pt = core.session.aead_decrypt(
            resp.payload,
            aad=b"app",
            epoch=resp.epoch,
            seq=resp.seq,
        )

        print("[client] decrypted echo:", pt.decode("utf-8", errors="replace"))

    finally:
        await io.close()


if __name__ == "__main__":
    asyncio.run(main())
