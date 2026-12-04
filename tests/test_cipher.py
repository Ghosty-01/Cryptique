import pytest

from cryptique.cipher import encrypt, decrypt, encrypt_file, decrypt_file


# ---------- in-memory encrypt / decrypt ----------

def test_round_trip():
    data = b"my secret plan"
    blob = encrypt(data, "correct horse")
    assert decrypt(blob, "correct horse") == data


def test_empty_plaintext():
    blob = encrypt(b"", "pass")
    assert decrypt(blob, "pass") == b""


def test_binary_data():
    data = bytes(range(256))
    assert decrypt(encrypt(data, "pass"), "pass") == data


def test_wrong_passphrase_is_rejected():
    blob = encrypt(b"secret", "right")
    with pytest.raises(ValueError):
        decrypt(blob, "wrong")


def test_tampered_data_is_rejected():
    blob = bytearray(encrypt(b"secret message", "pass"))
    blob[-1] ^= 1                      # flip one bit at the very end
    with pytest.raises(ValueError):
        decrypt(bytes(blob), "pass")


def test_too_short_data_is_rejected():
    with pytest.raises(ValueError):
        decrypt(b"abc", "pass")


def test_plaintext_not_visible_in_output():
    data = b"this text must never appear"
    blob = encrypt(data, "pass")
    assert data not in blob


def test_same_input_gives_different_output():
    # fresh random salt and nonce every time
    a = encrypt(b"same message", "same pass")
    b = encrypt(b"same message", "same pass")
    assert a != b


# ---------- file helpers ----------

def test_file_round_trip(tmp_path):
    src = tmp_path / "notes.txt"
    enc = tmp_path / "notes.txt.enc"
    back = tmp_path / "notes_back.txt"
    src.write_bytes(b"file contents here")

    encrypt_file(str(src), str(enc), "pass")
    decrypt_file(str(enc), str(back), "pass")

    assert back.read_bytes() == b"file contents here"
    assert src.read_bytes() == b"file contents here"   # original untouched


def test_wrong_passphrase_leaves_no_output_file(tmp_path):
    src = tmp_path / "notes.txt"
    enc = tmp_path / "notes.txt.enc"
    back = tmp_path / "notes_back.txt"
    src.write_bytes(b"data")
    encrypt_file(str(src), str(enc), "right")

    with pytest.raises(ValueError):
        decrypt_file(str(enc), str(back), "wrong")

    assert not back.exists()


def test_missing_input_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        encrypt_file(str(tmp_path / "nope.txt"), str(tmp_path / "out.enc"), "pass")
