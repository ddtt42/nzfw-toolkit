import pytest

from nzfw.crypto.der import decode_integers, encode_integer, encode_sequence


def test_encode_integer_keeps_der_sign_form():
    assert encode_integer(0) == bytes.fromhex("020100")
    assert encode_integer(0x7F) == bytes.fromhex("02017f")
    assert encode_integer(0x80) == bytes.fromhex("02020080")
    assert encode_integer(0x1234) == bytes.fromhex("02021234")


def test_encode_sequence_short_and_long_length():
    assert encode_sequence([encode_integer(1)]) == bytes.fromhex("3003020101")
    body = b"".join(encode_integer(i) for i in range(64))  # 192 bytes，强制长格式
    encoded = encode_sequence([body])
    assert encoded[0] == 0x30
    assert encoded[1] == 0x81
    assert encoded[2] == len(body)
    assert encoded[3:] == body


def test_decode_integers_round_trip():
    values = [0, 1, 0x7F, 0x80, 0x1234, (1 << 2047) + 7]
    encoded = b"".join(encode_integer(v) for v in values)
    assert decode_integers(encoded) == values


def test_decode_integers_stops_at_non_integer():
    encoded = encode_integer(5) + b"\x04\x02ab"
    assert decode_integers(encoded) == [5]


@pytest.mark.parametrize("buf", [b"\x02\x81", b"\x02\x81\x00", b"\x02\x05ab"])
def test_decode_rejects_truncated_or_non_canonical(buf):
    with pytest.raises(ValueError):
        decode_integers(buf)
