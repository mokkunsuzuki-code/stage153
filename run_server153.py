# MIT License © 2025 Motohiro Suzuki
"""
Stage153: Async QSP server runner

- Stage152/153 ProtocolCore を使用
- Handshake -> APP_DATA secure echo server
- Stage153: nonce = f(epoch, seq)
"""

from __future__ import annotations

import asyncio

from protocol.session import ProtocolConfig, ProtocolCore
from crypto.algorithms import AlgorithmSuite
from transport.io_async import AsyncFrameIO
from transport.message_frame import MessageFrame, FT_APP_DATA


def make_algorithm_suite() -> AlgorithmSuite:
    """
    Stage153: Algorithm Agility の正式初期化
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


async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    protocol_cfg: ProtocolConfig,
) -> None:
    peer = writer.get_extra_info("peername")
    print(f"[server] accepted from {peer}")

    io = AsyncFrameIO(reader, writer)
    core = ProtocolCore(protocol_cfg)

    try:
        await core.server_handshake(io)
        print(f"[server] handshake complete from {peer} sid={core.session.session_id}")

        while True:
            frame = await io.read_frame()
            if frame is None:
                print(f"[server] connection closed {peer}")
                return

            if frame.frame_type != FT_APP_DATA:
                continue

            pt = core.session.aead_decrypt(
                frame.payload,
                aad=b"app",
                epoch=frame.epoch,
                seq=frame.seq,
            )

            out_epoch = core.session.epoch
            out_seq = core.session.next_seq()

            ct = core.session.aead_encrypt(
                pt,
                aad=b"app",
                epoch=out_epoch,
                seq=out_seq,
            )

            resp = MessageFrame(
                frame_type=FT_APP_DATA,
                flags=0,
                session_id=core.session.session_id,
                epoch=out_epoch,
                seq=out_seq,
                payload=ct,
            )
            await io.write_frame(resp)

    except Exception as e:
        print(f"[server] error from {peer}: {e!r}")
    finally:
        await io.close()


async def main() -> None:
    suite = make_algorithm_suite()
    protocol_cfg = make_protocol_config(suite)

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, protocol_cfg),
        "127.0.0.1",
        9000,
    )

    print("[server] listening on 127.0.0.1:9000")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
