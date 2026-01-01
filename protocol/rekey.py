# MIT License © 2025 Motohiro Suzuki
"""
Stage151: protocol.rekey
"""

from __future__ import annotations


def should_rekey(seq: int, threshold: int) -> bool:
    return threshold > 0 and seq > 0 and (seq % threshold == 0)
