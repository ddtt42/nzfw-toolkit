import pytest

from nzfw.crypto.aes import aes_ctr_crypt

# NIST SP 800-38A, F.5.5 CTR-AES256.Encrypt
KEY = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
IV = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
CIPHERTEXT = bytes.fromhex(
    "601ec313775789a5b7a7f504bbf3d228"
    "f443e3ca4d62b59aca84e990cacaf5c5"
    "2b0930daa23de94ce87017ba2d84988d"
    "dfc9c58db67aada613c2dd08457941a6"
)


def test_nist_vector():
    assert aes_ctr_crypt(PLAINTEXT, KEY, IV) == CIPHERTEXT


def test_round_trip():
    data = bytes(range(64))
    encrypted = aes_ctr_crypt(data, KEY, IV)
    assert aes_ctr_crypt(encrypted, KEY, IV) == data


def test_counter_offset_skips_blocks():
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    data = bytes(range(32))
    counter = (int.from_bytes(IV, "big") + 2).to_bytes(16, "big")
    ecb = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    keystream = ecb.update(counter) + ecb.finalize()
    expected = bytes(a ^ b for a, b in zip(data[:16], keystream))
    assert aes_ctr_crypt(data[:16], KEY, IV, counter_offset_blocks=2) == expected


@pytest.mark.parametrize("key,iv", [(b"", IV), (b"x" * 31, IV), (KEY, b"")])
def test_rejects_bad_lengths(key, iv):
    with pytest.raises(ValueError):
        aes_ctr_crypt(b"data", key, iv)
