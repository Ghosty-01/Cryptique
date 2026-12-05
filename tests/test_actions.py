import pytest
from PIL import Image

from contextlib import contextmanager
from cryptique.actions import (
    CryptiqueError,
    capacity_action,
    decrypt_action,
    encrypt_action,
    hide_action,
    reveal_action,
    passphrase_warnings,
)


def set_passphrase(monkeypatch, value):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": value)


def make_image(path, size=(60, 60)):
    Image.new("RGB", size, (90, 140, 200)).save(path, format="PNG")


# ---------- encrypt and decrypt ----------

def test_encrypt_uses_default_output_name(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    src = tmp_path / "notes.txt"
    src.write_text("hello")

    out = encrypt_action(str(src))

    assert out == str(src) + ".enc"
    assert (tmp_path / "notes.txt.enc").exists()


def test_encrypt_then_decrypt_round_trip(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    src = tmp_path / "notes.txt"
    back = tmp_path / "back.txt"
    src.write_text("hello world")

    enc = encrypt_action(str(src))
    decrypt_action(enc, str(back))

    assert back.read_text() == "hello world"


def test_encrypt_missing_file(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    with pytest.raises(CryptiqueError):
        encrypt_action(str(tmp_path / "nope.txt"))


def test_overwrite_refused_without_force(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    src = tmp_path / "notes.txt"
    out = tmp_path / "notes.txt.enc"
    src.write_text("hello")
    out.write_text("already here")

    with pytest.raises(CryptiqueError):
        encrypt_action(str(src), str(out))

    assert out.read_text() == "already here"      # untouched


def test_overwrite_allowed_with_force(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    src = tmp_path / "notes.txt"
    out = tmp_path / "notes.txt.enc"
    src.write_text("hello")
    out.write_text("already here")

    encrypt_action(str(src), str(out), force=True)

    assert out.read_bytes() != b"already here"


def test_empty_passphrase_rejected(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "")
    src = tmp_path / "notes.txt"
    src.write_text("hello")

    with pytest.raises(CryptiqueError):
        encrypt_action(str(src))


def test_mismatched_passphrases_rejected(tmp_path, monkeypatch):
    answers = iter(["one", "two"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    src = tmp_path / "notes.txt"
    src.write_text("hello")

    with pytest.raises(CryptiqueError):
        encrypt_action(str(src))


def test_decrypt_wrong_passphrase(tmp_path, monkeypatch):
    src = tmp_path / "notes.txt"
    back = tmp_path / "back.txt"
    src.write_text("hello")

    set_passphrase(monkeypatch, "right")
    enc = encrypt_action(str(src))

    set_passphrase(monkeypatch, "wrong")
    with pytest.raises(CryptiqueError):
        decrypt_action(enc, str(back))

    assert not back.exists()


# ---------- hide and reveal ----------

def test_hide_rejects_non_png_output(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    img = tmp_path / "cover.png"
    secret = tmp_path / "secret.txt"
    make_image(img)
    secret.write_text("hi")

    with pytest.raises(CryptiqueError):
        hide_action(str(img), str(secret), str(tmp_path / "out.jpg"))


def test_hide_then_reveal_round_trip(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    img = tmp_path / "cover.png"
    secret = tmp_path / "secret.txt"
    hidden = tmp_path / "hidden.png"
    back = tmp_path / "back.txt"
    make_image(img)
    secret.write_text("my secret plan")

    hide_action(str(img), str(secret), str(hidden))
    reveal_action(str(hidden), str(back))

    assert back.read_text() == "my secret plan"


def test_reveal_wrong_passphrase_leaves_no_file(tmp_path, monkeypatch):
    img = tmp_path / "cover.png"
    secret = tmp_path / "secret.txt"
    hidden = tmp_path / "hidden.png"
    back = tmp_path / "back.txt"
    make_image(img)
    secret.write_text("my secret plan")

    set_passphrase(monkeypatch, "right")
    hide_action(str(img), str(secret), str(hidden))

    set_passphrase(monkeypatch, "wrong")
    with pytest.raises(CryptiqueError):
        reveal_action(str(hidden), str(back))

    assert not back.exists()


def test_reveal_missing_image(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    with pytest.raises(CryptiqueError):
        reveal_action(str(tmp_path / "nope.png"), str(tmp_path / "out.txt"))


def test_capacity_matches_what_hide_accepts(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    img = tmp_path / "cover.png"
    make_image(img, size=(20, 20))

    raw, usable = capacity_action(str(img))
    assert (raw, usable) == (146, 102)

    fits = tmp_path / "fits.txt"
    fits.write_bytes(b"x" * usable)
    hide_action(str(img), str(fits), str(tmp_path / "hidden.png"))    # fits exactly

    too_big = tmp_path / "big.txt"
    too_big.write_bytes(b"x" * (usable + 1))
    with pytest.raises(CryptiqueError):
        hide_action(str(img), str(too_big), str(tmp_path / "hidden2.png"))



def test_weak_passphrases_get_warnings():
    assert passphrase_warnings("123456")
    assert passphrase_warnings("short")


def test_strong_passphrase_gets_no_warnings():
    assert passphrase_warnings("blue-tractor-lantern-moss") == []





def test_busy_indicator_wraps_the_slow_work(tmp_path, monkeypatch):
    set_passphrase(monkeypatch, "pass")
    messages = []

    @contextmanager
    def fake_busy(message):
        messages.append(message)
        yield

    src = tmp_path / "notes.txt"
    src.write_text("hello")

    encrypt_action(str(src), busy=fake_busy)

    assert messages == ["Encrypting..."]

