import pytest

from nzfw.container import decrypt, encrypt, parse, to_body
from nzfw.errors import FormatError
from nzfw.verify import verify
from support import MATERIAL, build_body, build_package


def test_parse_splits_header_and_ciphertext():
    raw = build_package([("a.bin", b"hello")])
    package = parse(raw)
    assert package.header == raw[:0x260]
    assert package.ciphertext == raw[0x280:]


def test_parse_rejects_short_and_bad_magic():
    with pytest.raises(FormatError):
        parse(b"\0" * 0x100)
    corrupted = bytearray(build_package([("a.bin", b"hello")]))
    corrupted[0] ^= 0xFF
    with pytest.raises(FormatError):
        parse(bytes(corrupted))
    mirror = bytearray(build_package([("a.bin", b"hello")]))
    mirror[0x220] ^= 0xFF
    with pytest.raises(FormatError):
        parse(bytes(mirror))


def test_decrypt_reads_components():
    raw = build_package([("a.bin", b"hello"), ("b.bin", bytes(range(40)))])
    package = decrypt(parse(raw), MATERIAL)
    assert [c.name for c in package.components] == ["a.bin", "b.bin"]
    assert [c.data for c in package.components] == [b"hello", bytes(range(40))]
    assert to_body(package) == build_body([("a.bin", b"hello"), ("b.bin", bytes(range(40)))])


def test_encrypt_inverts_decrypt():
    raw = build_package([("a.bin", b"hello"), ("b.bin", bytes(range(40)))])
    assert encrypt(decrypt(parse(raw), MATERIAL), MATERIAL) == raw


def test_round_trip_preserves_alignment_padding():
    raw = build_package([("a.bin", b"x" * 5), ("b.bin", b"y" * 17)], padding=16)
    package = decrypt(parse(raw), MATERIAL)
    assert encrypt(package, MATERIAL) == raw


@pytest.mark.parametrize("kwargs", [
    {"label": b"X" * 32},
    {"count": 0},
    {"dirsize": 1},
])
def test_decrypt_rejects_malformed_body(kwargs):
    with pytest.raises(FormatError):
        decrypt(parse(build_package([("a.bin", b"hello")], **kwargs)), MATERIAL)


@pytest.mark.parametrize("name", ["../escape.bin", "..\\escape.bin", "/abs.bin"])
def test_decrypt_rejects_unsafe_component_names(name):
    with pytest.raises(FormatError):
        decrypt(parse(build_package([(name, b"x")])), MATERIAL)


def test_verify_passes_for_valid_package():
    package = decrypt(parse(build_package([("a.bin", b"hello")])), MATERIAL)
    report = verify(package)
    assert report.ok
    assert report.whole_crc_ok
    assert [check.ok for check in report.components] == [True]
    assert report.digest_ok is None


def test_verify_detects_component_crc():
    package = decrypt(parse(build_package([("a.bin", b"hello")], corrupt_crc=True)), MATERIAL)
    report = verify(package)
    assert not report.ok
    assert report.whole_crc_ok
    assert [check.ok for check in report.components] == [False]


def test_verify_detects_whole_crc():
    package = decrypt(parse(build_package([("a.bin", b"hello")], corrupt_trailer=True)), MATERIAL)
    report = verify(package)
    assert not report.ok
    assert not report.whole_crc_ok
