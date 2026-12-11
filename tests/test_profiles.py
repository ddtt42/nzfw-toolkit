import pytest

from nzfw.errors import UnsupportedModelError
from nzfw.profiles import registry


def test_resolve_by_name():
    profile = registry.resolve("z6iii")
    assert profile.name == "z6iii"
    assert profile.component_alignment == 1
    assert registry.resolve("zr").component_alignment == 16


def test_resolve_by_identity_marker():
    assert registry.resolve(None, b"junk EG2010 Z6_3 junk").name == "z6iii"
    assert registry.resolve(None, b"junk ZR_0000 junk").name == "zr"


def test_unknown_or_ambiguous_model_raises():
    with pytest.raises(UnsupportedModelError):
        registry.resolve("unknown")
    with pytest.raises(UnsupportedModelError):
        registry.resolve(None, b"no model marker")


def test_duplicate_registration_rejected():
    with pytest.raises(ValueError):
        registry.register(registry.resolve("z6iii"))
