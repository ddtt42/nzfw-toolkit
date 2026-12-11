"""最小 ASN.1 DER 编解码，只覆盖 RSAPrivateKey 需要的 INTEGER/SEQUENCE。"""
from __future__ import annotations

from collections.abc import Iterable


def encode_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER 长度不能为负")
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def encode_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("DER INTEGER 只支持非负值")
    body = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if body[0] & 0x80:
        body = b"\0" + body
    return b"\x02" + encode_length(len(body)) + body


def encode_sequence(parts: Iterable[bytes]) -> bytes:
    body = b"".join(parts)
    return b"\x30" + encode_length(len(body)) + body


def decode_integers(data: bytes) -> list[int]:
    """从头连续解析 INTEGER，遇到非 INTEGER 或截断即停止。"""
    values: list[int] = []
    position = 0
    while position + 2 <= len(data) and data[position] == 0x02:
        length = data[position + 1]
        header = 2
        if length & 0x80:
            count = length & 0x7F
            if count == 0:
                raise ValueError("非规范 DER 长度编码（0x80）")
            if position + 2 + count > len(data):
                raise ValueError("DER 长度字段被截断")
            length_bytes = data[position + 2:position + 2 + count]
            if length_bytes[0] == 0:
                raise ValueError("非规范 DER 长度编码（前导零）")
            length = int.from_bytes(length_bytes, "big")
            header = 2 + count
        body = data[position + header:position + header + length]
        if len(body) != length:
            raise ValueError("DER INTEGER 被截断")
        values.append(int.from_bytes(body, "big"))
        position += header + length
    return values
