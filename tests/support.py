"""测试用的合成固件包构造器（不随产品代码发布）。"""
import binascii
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from nzfw.crypto.material import AesMaterial

MAGIC = bytes([0x42, 0x06, 0x01, 0xF5, 0x7F, 0x69, 0x30, 0x8E, 0xAB, 0x4D, 0x2A, 0x4E,
               0xA3, 0xF4, 0x86, 0xE2, 0x56, 0xD9, 0x3C, 0x6D, 0x8F, 0x16, 0x5C, 0x96,
               0x8E, 0x99, 0xE4, 0xD2, 0x0A, 0x02, 0x9F, 0xB3])
MATERIAL = AesMaterial(bytes(range(32)), bytes(range(16)))


def build_body(components, *, padding=0, label=b" " * 32, count=None,
               dirsize=None, corrupt_crc=False, corrupt_trailer=False,
               trailer_reserved=b"\0" * 14):
    directory_size = 48 + 32 * len(components)
    entries = b""
    blobs = b""
    offset = directory_size
    for name, payload in components:
        crc = binascii.crc_hqx(payload, 0)
        if corrupt_crc:
            crc ^= 0xFFFF
        blob = payload + struct.pack(">H", crc)
        gap = (-offset) % padding if padding else 0
        offset += gap
        entries += (name.encode().ljust(16, b"\0")
                    + struct.pack(">II", offset, len(blob)) + b"\0" * 8)
        blobs += b"\0" * gap + blob
        offset += len(blob)
    body = (label
            + struct.pack(">II", len(components) if count is None else count,
                          directory_size if dirsize is None else dirsize)
            + b"\0" * 8 + entries + blobs)
    if padding:
        body += b"\0" * ((-len(body)) % padding)
    crc = binascii.crc_hqx(body, 0)
    if corrupt_trailer:
        crc ^= 0xFFFF
    return body + struct.pack(">H", crc) + trailer_reserved


def build_package(components, **kwargs):
    body = build_body(components, **kwargs)
    header = MAGIC + bytes(0x200) + MAGIC[::-1] + bytes(0x20)
    counter = ((int.from_bytes(MATERIAL.iv, "big") + 2) & ((1 << 128) - 1)).to_bytes(16, "big")
    worker = Cipher(algorithms.AES(MATERIAL.key), modes.CTR(counter)).encryptor()
    ciphertext = worker.update(body[32:]) + worker.finalize()
    return header + body[:32] + ciphertext
