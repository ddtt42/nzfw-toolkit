"""固件容器：外层头、目录与组件。"""
from __future__ import annotations

import binascii
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
from typing import Protocol

from nzfw.crypto.aes import aes_ctr_crypt
from nzfw.crypto.material import AesMaterial
from nzfw.errors import FormatError, UnsupportedModelError

MAGIC = bytes([0x42, 0x06, 0x01, 0xF5, 0x7F, 0x69, 0x30, 0x8E, 0xAB, 0x4D, 0x2A, 0x4E,
               0xA3, 0xF4, 0x86, 0xE2, 0x56, 0xD9, 0x3C, 0x6D, 0x8F, 0x16, 0x5C, 0x96,
               0x8E, 0x99, 0xE4, 0xD2, 0x0A, 0x02, 0x9F, 0xB3])

HEADER_SIZE = 0x260
LABEL_SIZE = 32
LABEL = b" " * LABEL_SIZE
DIRECTORY_HEADER_SIZE = 0x30
ENTRY_SIZE = 0x20
MAX_COMPONENTS = 256
TRAILER_SIZE = 16
MIRROR_OFFSET = 0x220
COUNTER_OFFSET_BLOCKS = 2


@dataclass(frozen=True)
class EncryptedPackage:
    header: bytes
    label: bytes
    ciphertext: bytes
    source: Path | None = None


@dataclass(frozen=True)
class Component:
    name: str
    data: bytes       # 不含 CRC 的载荷
    offset: int = 0   # 相对内层明文起点（0x260）；由容器布局决定
    length: int = 0   # 含末尾 2 字节 CRC
    stored_crc: int = 0


@dataclass(frozen=True)
class FirmwarePackage:
    header: bytes
    components: tuple[Component, ...]
    trailer_crc: int
    trailer_reserved: bytes
    body_length: int
    source: Path | None = None


def parse(raw: bytes, source: Path | None = None) -> EncryptedPackage:
    """只解析外层结构，不需要密钥。"""
    minimum = HEADER_SIZE + LABEL_SIZE
    if len(raw) < minimum:
        raise FormatError(f"固件包过短：{len(raw)} < {minimum}")
    if raw[:len(MAGIC)] != MAGIC:
        raise FormatError("外层头 magic 不符")
    if raw[MIRROR_OFFSET:MIRROR_OFFSET + len(MAGIC)] != MAGIC[::-1]:
        raise FormatError("外层头镜像不符")
    return EncryptedPackage(
        header=raw[:HEADER_SIZE],
        label=raw[HEADER_SIZE:HEADER_SIZE + LABEL_SIZE],
        ciphertext=raw[HEADER_SIZE + LABEL_SIZE:],
        source=source,
    )


def decrypt(package: EncryptedPackage, material: AesMaterial) -> FirmwarePackage:
    if len(package.label) != LABEL_SIZE or package.label != LABEL:
        raise FormatError("明文标签不是 32 个空格")
    plaintext = aes_ctr_crypt(
        package.ciphertext, material.key, material.iv,
        counter_offset_blocks=COUNTER_OFFSET_BLOCKS,
    )
    body = package.label + plaintext
    if len(body) < DIRECTORY_HEADER_SIZE + TRAILER_SIZE:
        raise FormatError(f"内层明文过短：{len(body)}")

    count, directory_size = struct.unpack_from(">II", body, 0x20)
    if not 1 <= count <= MAX_COMPONENTS:
        raise FormatError(f"模块数不合理：{count}")
    if directory_size != DIRECTORY_HEADER_SIZE + ENTRY_SIZE * count:
        raise FormatError(f"目录长度 {directory_size} 与模块数 {count} 不符")
    directory_end = DIRECTORY_HEADER_SIZE + ENTRY_SIZE * count
    payload_end = len(body) - TRAILER_SIZE
    if directory_end > payload_end:
        raise FormatError("目录越过尾部数据")

    components = []
    names = set()
    for index in range(count):
        position = DIRECTORY_HEADER_SIZE + index * ENTRY_SIZE
        raw_name = body[position:position + 16].split(b"\0")[0]
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError as exc:
            raise FormatError(f"模块名不是 ASCII：{raw_name!r}") from exc
        if (not name or name in names or name in (".", "..")
                or "/" in name or "\\" in name):
            raise FormatError(f"模块名不可用：{name!r}")
        names.add(name)
        offset, length = struct.unpack_from(">II", body, position + 16)
        if length < 2 or offset < directory_end or offset + length > payload_end:
            raise FormatError(f"模块 {name!r} 的范围越界：{offset:#x}+{length:#x}")
        stored_crc = struct.unpack_from(">H", body, offset + length - 2)[0]
        components.append(Component(
            name=name,
            offset=offset,
            length=length,
            data=body[offset:offset + length - 2],
            stored_crc=stored_crc,
        ))

    return FirmwarePackage(
        header=package.header,
        components=tuple(components),
        trailer_crc=struct.unpack_from(">H", body, payload_end)[0],
        trailer_reserved=body[payload_end + 2:],
        body_length=len(body),
        source=package.source,
    )


def to_body(package: FirmwarePackage) -> bytes:
    """按记录的偏移重建完整内层明文（空隙为对齐填充，保持零）。"""
    body = bytearray(package.body_length)
    body[:LABEL_SIZE] = LABEL
    struct.pack_into(">II", body, 0x20, len(package.components),
                     DIRECTORY_HEADER_SIZE + ENTRY_SIZE * len(package.components))
    for index, component in enumerate(package.components):
        position = DIRECTORY_HEADER_SIZE + index * ENTRY_SIZE
        body[position:position + 16] = component.name.encode("ascii").ljust(16, b"\0")
        struct.pack_into(">II", body, position + 16, component.offset, component.length)
        body[component.offset:component.offset + len(component.data)] = component.data
        struct.pack_into(">H", body, component.offset + component.length - 2,
                         component.stored_crc)
    struct.pack_into(">H", body, package.body_length - TRAILER_SIZE, package.trailer_crc)
    body[package.body_length - TRAILER_SIZE + 2:] = package.trailer_reserved
    return bytes(body)


def encrypt(package: FirmwarePackage, material: AesMaterial) -> bytes:
    body = to_body(package)
    ciphertext = aes_ctr_crypt(
        body[LABEL_SIZE:], material.key, material.iv,
        counter_offset_blocks=COUNTER_OFFSET_BLOCKS,
    )
    return package.header + body[:LABEL_SIZE] + ciphertext


class LayoutProfile(Protocol):
    """核心层只需要这几个属性；机型知识由 profiles 层注入。"""

    component_alignment: int
    display_name: str
    supports_repack: bool


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def _layout(components: Sequence[Component], alignment: int) -> tuple[tuple[Component, ...], int]:
    offset = _align_up(DIRECTORY_HEADER_SIZE + ENTRY_SIZE * len(components), alignment)
    laid_out = []
    for component in components:
        offset = _align_up(offset, alignment)
        laid_out.append(Component(
            name=component.name,
            data=component.data,
            offset=offset,
            length=len(component.data) + 2,
            stored_crc=binascii.crc_hqx(component.data, 0),
        ))
        offset += len(component.data) + 2
    return tuple(laid_out), _align_up(offset, alignment) + TRAILER_SIZE


def pack(
    components: Sequence[Component],
    header: bytes,
    material: AesMaterial,
    profile: LayoutProfile,
    *,
    k8: bytes | None = None,
    digest: bytes | None = None,
    trailer_reserved: bytes | None = None,
) -> bytes:
    """按 profile 的对齐规则重排组件，重算 CRC 与摘要后加密。"""
    if (len(header) != HEADER_SIZE or header[:len(MAGIC)] != MAGIC
            or header[MIRROR_OFFSET:MIRROR_OFFSET + len(MAGIC)] != MAGIC[::-1]):
        raise FormatError("外层头无效")
    if not 1 <= len(components) <= MAX_COMPONENTS:
        raise FormatError(f"模块数不合理：{len(components)}")

    trailer = b"\0" * (TRAILER_SIZE - 2) if trailer_reserved is None else trailer_reserved
    if len(trailer) != TRAILER_SIZE - 2:
        raise ValueError(f"尾部保留字段必须是 {TRAILER_SIZE - 2} 字节，实际 {len(trailer)}")
    laid_out, body_length = _layout(tuple(components), profile.component_alignment)
    body = bytearray(to_body(FirmwarePackage(
        header=b"",
        components=laid_out,
        trailer_crc=0,
        trailer_reserved=trailer,
        body_length=body_length,
    )))
    struct.pack_into(">H", body, body_length - TRAILER_SIZE,
                     binascii.crc_hqx(bytes(body[:body_length - TRAILER_SIZE]), 0))

    if k8 is not None:
        digest = hashlib.sha1(bytes(body) + k8).digest()
    elif digest is None:
        raise UnsupportedModelError(
            f"{profile.display_name} 缺少 K8，无法重算外层摘要；请提供 k8"
        )
    if len(digest) != 20:
        raise ValueError(f"外层摘要必须是 20 字节，实际 {len(digest)}")

    new_header = bytearray(header)
    new_header[0x240:0x254] = digest
    ciphertext = aes_ctr_crypt(
        bytes(body[LABEL_SIZE:]), material.key, material.iv,
        counter_offset_blocks=COUNTER_OFFSET_BLOCKS,
    )
    return bytes(new_header) + bytes(body[:LABEL_SIZE]) + ciphertext


def repack(
    package: FirmwarePackage,
    replacements: Mapping[str, bytes],
    material: AesMaterial,
    profile: LayoutProfile,
    *,
    k8: bytes | None = None,
) -> bytes:
    """替换指定模块后重新打包；有替换时必须提供 K8 重算摘要。"""
    if not profile.supports_repack:
        raise UnsupportedModelError(
            f"{profile.display_name} 未声明支持重打包；"
            "取得该机型的 K8 并把 profile 的 supports_repack 改为 True 后再试"
        )
    known = {component.name for component in package.components}
    for name in replacements:
        if name not in known:
            raise KeyError(name)
    updated = tuple(
        Component(component.name, replacements.get(component.name, component.data))
        for component in package.components
    )
    # 无替换时正文不变，可以沿用原摘要。
    digest = None if replacements else package.header[0x240:0x254]
    return pack(updated, package.header, material, profile, k8=k8, digest=digest,
                trailer_reserved=package.trailer_reserved)
