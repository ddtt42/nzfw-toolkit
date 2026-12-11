import pytest

from nzfw.crypto.material import AesMaterial
from nzfw.errors import FirmwareToolError, KeyMaterialError


def test_holds_key_and_iv():
    material = AesMaterial(bytes(range(32)), bytes(range(16)))
    assert material.key == bytes(range(32))
    assert material.iv == bytes(range(16))


def test_repr_is_redacted():
    material = AesMaterial(bytes(range(32)), bytes(range(16)))
    assert repr(material) == "AesMaterial(<redacted>)"
    assert "0102" not in repr(material)


@pytest.mark.parametrize("key,iv", [(b"x" * 31, b"y" * 16), (b"x" * 32, b"y" * 15)])
def test_rejects_bad_lengths(key, iv):
    with pytest.raises(ValueError):
        AesMaterial(key, iv)


def test_error_hierarchy():
    assert issubclass(KeyMaterialError, FirmwareToolError)
