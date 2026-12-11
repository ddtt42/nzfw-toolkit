import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from nzfw.crypto.rsa import RsaPrivateKey
from nzfw.errors import KeyMaterialError


@pytest.fixture(scope="module")
def reference_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


@pytest.fixture(scope="module")
def key(reference_key):
    numbers = reference_key.private_numbers()
    public = numbers.public_numbers
    return RsaPrivateKey(
        n=public.n, e=public.e, d=numbers.d,
        p=numbers.p, q=numbers.q,
        dp=numbers.dmp1, dq=numbers.dmq1, qinv=numbers.iqmp,
    )


def test_decrypts_pkcs1v15(key, reference_key):
    message = b"shared key material"
    ciphertext = reference_key.public_key().encrypt(message, padding.PKCS1v15())
    assert key.decrypt_pkcs1v15(ciphertext) == message


def test_pem_round_trip(key, reference_key):
    restored = RsaPrivateKey.from_pem(key.to_pem())
    assert (restored.n, restored.e, restored.d) == (key.n, key.e, key.d)
    ciphertext = reference_key.public_key().encrypt(b"again", padding.PKCS1v15())
    assert restored.decrypt_pkcs1v15(ciphertext) == b"again"


def test_repr_is_redacted(key):
    assert repr(key) == "RsaPrivateKey(<redacted>)"


def test_rejects_short_padding(key, reference_key):
    numbers = reference_key.private_numbers()
    n, e = numbers.public_numbers.n, numbers.public_numbers.e
    size = (n.bit_length() + 7) // 8
    block = (b"\x00\x02" + b"\xaa\xbb" + b"\x00" + b"msg").ljust(size, b"\x00")
    ciphertext = pow(int.from_bytes(block, "big"), e, n).to_bytes(size, "big")
    with pytest.raises(KeyMaterialError):
        key.decrypt_pkcs1v15(ciphertext)


def test_rejects_wrong_padding(key):
    # 1 解密后是 00..01，块头确定不是 00 02。
    invalid = b"\0" * (key.size_bytes - 1) + b"\x01"
    with pytest.raises(KeyMaterialError):
        key.decrypt_pkcs1v15(invalid)
