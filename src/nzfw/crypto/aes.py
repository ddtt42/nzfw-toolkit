"""AES-256-CTR；加密与解密是同一个操作。"""
from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_COUNTER_MODULUS = 1 << 128


def aes_ctr_crypt(
    data: bytes,
    key: bytes,
    iv: bytes,
    *,
    counter_offset_blocks: int = 0,
) -> bytes:
    """用 AES-256-CTR 处理 ``data``。

    ``counter_offset_blocks`` 在 IV 上按大端计数器偏移若干个 16 字节块，
    用于跳过容器里以明文保存的标签块。
    """
    if len(key) != 32:
        raise ValueError(f"AES 密钥必须是 32 字节，实际 {len(key)}")
    if len(iv) != 16:
        raise ValueError(f"CTR IV 必须是 16 字节，实际 {len(iv)}")
    counter = (int.from_bytes(iv, "big") + counter_offset_blocks) % _COUNTER_MODULUS
    cipher = Cipher(algorithms.AES(key), modes.CTR(counter.to_bytes(16, "big")))
    worker = cipher.decryptor()
    return worker.update(data) + worker.finalize()
