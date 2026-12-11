import hashlib

import pytest

from nzfw.container import Component, decrypt, pack, parse, repack, to_body
from nzfw.crypto.material import AesMaterial
from nzfw.errors import UnsupportedModelError
from nzfw.profiles import registry
from nzfw.verify import verify
from support import build_package

MAGIC = bytes([0x42, 0x06, 0x01, 0xF5, 0x7F, 0x69, 0x30, 0x8E, 0xAB, 0x4D, 0x2A, 0x4E,
               0xA3, 0xF4, 0x86, 0xE2, 0x56, 0xD9, 0x3C, 0x6D, 0x8F, 0x16, 0x5C, 0x96,
               0x8E, 0x99, 0xE4, 0xD2, 0x0A, 0x02, 0x9F, 0xB3])
MATERIAL = AesMaterial(bytes(range(32)), bytes(range(16)))
K8 = b"12345678"
Z6III = registry.resolve("z6iii")
ZR = registry.resolve("zr")


def header(digest: bytes = bytes(20)) -> bytes:
    # 0x000 magic | 0x020 slot A/B | 0x220 mirror | 0x240 digest | 0x254 12 字节
    return MAGIC + bytes(0x200) + MAGIC[::-1] + digest + bytes(12)


def components():
    return [Component("a.bin", b"hello"), Component("b.bin", bytes(range(40)))]


def test_pack_produces_verifiable_package():
    raw = pack(components(), header(), MATERIAL, Z6III, k8=K8)
    package = decrypt(parse(raw), MATERIAL)
    assert [c.name for c in package.components] == ["a.bin", "b.bin"]
    assert verify(package).ok


def test_pack_writes_salted_digest():
    raw = pack(components(), header(), MATERIAL, Z6III, k8=K8)
    body = to_body(decrypt(parse(raw), MATERIAL))
    expected = hashlib.sha1(body + K8).digest()
    assert raw[0x240:0x254] == expected


def test_pack_requires_digest_source():
    with pytest.raises(UnsupportedModelError):
        pack(components(), header(), MATERIAL, Z6III)


def test_pack_can_reuse_digest():
    digest = bytes(range(20))
    raw = pack(components(), header(digest), MATERIAL, Z6III, digest=digest)
    assert raw[0x240:0x254] == digest


def test_pack_aligns_components_for_zr():
    raw = pack(components(), header(), MATERIAL, ZR, k8=K8)
    package = decrypt(parse(raw), MATERIAL)
    offsets = [c.offset for c in package.components]
    # 目录 2 项结束于 0x70；0x70 + 7 = 0x77，下一个对齐到 0x80。
    assert offsets == [0x70, 0x80]
    assert all(offset % 16 == 0 for offset in offsets)
    assert verify(package).ok


def test_repack_replaces_component():
    raw = pack(components(), header(), MATERIAL, Z6III, k8=K8)
    package = decrypt(parse(raw), MATERIAL)
    updated = repack(package, {"b.bin": b"new data"}, MATERIAL, Z6III, k8=K8)
    result = decrypt(parse(updated), MATERIAL)
    assert [c.data for c in result.components] == [b"hello", b"new data"]
    assert verify(result).ok


def test_repack_rejects_unknown_component():
    package = decrypt(parse(pack(components(), header(), MATERIAL, Z6III, k8=K8)), MATERIAL)
    with pytest.raises(KeyError):
        repack(package, {"missing.bin": b"x"}, MATERIAL, Z6III, k8=K8)


def test_repack_with_change_requires_k8():
    package = decrypt(parse(pack(components(), header(), MATERIAL, Z6III, k8=K8)), MATERIAL)
    with pytest.raises(UnsupportedModelError):
        repack(package, {"a.bin": b"x"}, MATERIAL, Z6III)


def test_repack_without_change_is_byte_identical():
    raw = pack(components(), header(), MATERIAL, Z6III, k8=K8)
    package = decrypt(parse(raw), MATERIAL)
    assert repack(package, {}, MATERIAL, Z6III) == raw


def test_repack_rejects_profile_without_repack_support():
    raw = pack(components(), header(), MATERIAL, Z6III, k8=K8)
    package = decrypt(parse(raw), MATERIAL)
    with pytest.raises(UnsupportedModelError):
        repack(package, {}, MATERIAL, ZR, k8=K8)


def test_repack_preserves_trailer_reserved():
    raw = build_package([("a.bin", b"hello")], trailer_reserved=bytes(range(14)))
    package = decrypt(parse(raw), MATERIAL)
    assert repack(package, {}, MATERIAL, Z6III) == raw
