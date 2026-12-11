"""RSA 私钥值对象：PEM 读写与 PKCS#1 v1.5 解密。"""
from __future__ import annotations

import base64
from dataclasses import dataclass

from nzfw.crypto.der import decode_integers, encode_integer, encode_sequence
from nzfw.errors import KeyMaterialError

_PEM_HEADER = b"-----BEGIN RSA PRIVATE KEY-----"
_PEM_FOOTER = b"-----END RSA PRIVATE KEY-----"


@dataclass(frozen=True)
class RsaPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    def __repr__(self) -> str:
        return "RsaPrivateKey(<redacted>)"

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def decrypt_pkcs1v15(self, ciphertext: bytes) -> bytes:
        """解一个 PKCS#1 v1.5 type 2 块，返回其中的消息。"""
        size = self.size_bytes
        if len(ciphertext) != size:
            raise KeyMaterialError(f"密文长度 {len(ciphertext)} != 模数长度 {size}")
        block = pow(int.from_bytes(ciphertext, "big"), self.d, self.n).to_bytes(size, "big")
        if block[0] != 0 or block[1] != 2:
            raise KeyMaterialError("PKCS#1 v1.5 块头不是 00 02")
        separator = block.find(b"\0", 2)
        if separator < 0:
            raise KeyMaterialError("PKCS#1 v1.5 缺少分隔 0 字节")
        if separator < 10:
            raise KeyMaterialError("PKCS#1 v1.5 填充串不足 8 字节")
        return block[separator + 1:]

    def to_pem(self) -> bytes:
        der = encode_sequence([
            encode_integer(0),
            encode_integer(self.n),
            encode_integer(self.e),
            encode_integer(self.d),
            encode_integer(self.p),
            encode_integer(self.q),
            encode_integer(self.dp),
            encode_integer(self.dq),
            encode_integer(self.qinv),
        ])
        body = base64.b64encode(der).decode("ascii")
        lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        return f"{_PEM_HEADER.decode()}\n{lines}\n{_PEM_FOOTER.decode()}\n".encode("ascii")

    @classmethod
    def from_pem(cls, text: bytes) -> "RsaPrivateKey":
        lines = [line.strip() for line in text.splitlines()
                 if line.strip() and not line.startswith(b"-----")]
        try:
            der = base64.b64decode(b"".join(lines), validate=True)
        except Exception as exc:  # binascii.Error 等
            raise KeyMaterialError(f"PEM base64 无法解析：{exc}") from exc
        if len(der) < 2 or der[0] != 0x30:
            raise KeyMaterialError("PEM 内容不是 DER SEQUENCE")
        length = der[1]
        header = 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(der[2:2 + count], "big")
            header = 2 + count
        content = der[header:header + length]
        if len(content) != length:
            raise KeyMaterialError("DER SEQUENCE 长度被截断")
        try:
            values = decode_integers(content)
        except ValueError as exc:
            raise KeyMaterialError(f"DER INTEGER 解析失败：{exc}") from exc
        if len(values) != 9 or values[0] != 0:
            raise KeyMaterialError(f"RSAPrivateKey 字段数或版本不符：{len(values)}")
        return cls(*values[1:])
