import pytest
from PIL import Image

from cryptique.cipher import encrypt, decrypt
from cryptique.stego import embed, extract


def make_image(path, size=(60, 60)):
    Image.new("RGB", size, (90, 140, 200)).save(path, format="PNG")


def test_hide_and_reveal_round_trip(tmp_path):
    cover = tmp_path / "cover.png"
    hidden = tmp_path / "hidden.png"
    make_image(cover)
    secret = b"my secret plan"

    embed(str(cover), encrypt(secret, "pass"), str(hidden))
    recovered = decrypt(extract(str(hidden)), "pass")

    assert recovered == secret


def test_reveal_with_wrong_passphrase_fails(tmp_path):
    cover = tmp_path / "cover.png"
    hidden = tmp_path / "hidden.png"
    make_image(cover)

    embed(str(cover), encrypt(b"secret", "right"), str(hidden))

    with pytest.raises(ValueError):
        decrypt(extract(str(hidden)), "wrong")


def test_secret_too_big_for_image(tmp_path):
    cover = tmp_path / "cover.png"
    hidden = tmp_path / "hidden.png"
    make_image(cover, size=(10, 10))

    with pytest.raises(ValueError):
        embed(str(cover), encrypt(b"x" * 500, "pass"), str(hidden))
