"""密钥材料值对象；``repr`` 固定脱敏，避免进入日志。"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AesMaterial:
    key: bytes  # 32 字节
    iv: bytes   # 16 字节

    def __post_init__(self) -> None:
        if len(self.key) != 32:
            raise ValueError(f"AES 密钥必须是 32 字节，实际 {len(self.key)}")
        if len(self.iv) != 16:
            raise ValueError(f"CTR IV 必须是 16 字节，实际 {len(self.iv)}")

    def __repr__(self) -> str:
        return "AesMaterial(<redacted>)"
