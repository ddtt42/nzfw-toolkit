"""离线校验：组件 CRC、整包 CRC 与外层加盐 SHA-1。"""
from __future__ import annotations

import binascii
from dataclasses import dataclass
import hashlib
import struct

from nzfw.container import TRAILER_SIZE, FirmwarePackage, to_body


@dataclass(frozen=True)
class ComponentCheck:
    name: str
    stored_crc: int
    computed_crc: int

    @property
    def ok(self) -> bool:
        return self.stored_crc == self.computed_crc


@dataclass(frozen=True)
class VerificationReport:
    components: tuple[ComponentCheck, ...]
    whole_crc_ok: bool
    digest_ok: bool | None = None

    @property
    def ok(self) -> bool:
        return (all(check.ok for check in self.components)
                and self.whole_crc_ok
                and self.digest_ok is not False)


def verify(package: FirmwarePackage, k8: bytes | None = None) -> VerificationReport:
    if k8 is not None and len(k8) != 8:
        raise ValueError(f"K8 必须是 8 字节，实际 {len(k8)}")
    checks = tuple(
        ComponentCheck(c.name, c.stored_crc, binascii.crc_hqx(c.data, 0))
        for c in package.components
    )
    body = to_body(package)
    stored = struct.unpack_from(">H", body, len(body) - TRAILER_SIZE)[0]
    whole_crc_ok = binascii.crc_hqx(body[:-TRAILER_SIZE], 0) == stored
    digest_ok = None
    if k8 is not None:
        digest_ok = hashlib.sha1(body + k8).digest() == package.header[0x240:0x254]
    return VerificationReport(components=checks, whole_crc_ok=whole_crc_ok,
                              digest_ok=digest_ok)
