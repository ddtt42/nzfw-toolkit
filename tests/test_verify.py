from nzfw.container import Component, decrypt, pack, parse
from nzfw.crypto.material import AesMaterial
from nzfw.profiles import registry
from nzfw.verify import verify
from support import MAGIC

MATERIAL = AesMaterial(bytes(range(32)), bytes(range(16)))
K8 = b"12345678"
Z6III = registry.resolve("z6iii")


def header(digest: bytes = bytes(20)) -> bytes:
    return MAGIC + bytes(0x200) + MAGIC[::-1] + digest + bytes(12)


def make_package():
    raw = pack([Component("a.bin", b"hello")], header(), MATERIAL, Z6III, k8=K8)
    return decrypt(parse(raw), MATERIAL), raw


def test_digest_is_checked_when_k8_is_given():
    package, _ = make_package()
    report = verify(package, k8=K8)
    assert report.digest_ok is True
    assert report.ok


def test_digest_mismatch_fails():
    package, _ = make_package()
    report = verify(package, k8=b"00000000")
    assert report.digest_ok is False
    assert not report.ok


def test_digest_is_unknown_without_k8():
    package, _ = make_package()
    assert verify(package).digest_ok is None
