import pytest
from PIL import Image


from cryptique.stego import bytes_to_bits, bits_to_bytes, embed, extract, image_capacity


def make_image(path, size=(20, 20), color=(100, 150, 200)):
    """Create a small PNG for testing."""
    Image.new("RGB", size, color).save(path, format="PNG")


# ---------- bit helpers ----------

def test_bytes_to_bits_known_value():
    # the letter H is 72, which is 0 1 0 0 1 0 0 0 on the switch row
    assert bytes_to_bits(b"H") == [0, 1, 0, 0, 1, 0, 0, 0]


def test_bits_to_bytes_known_value():
    assert bits_to_bytes([0, 1, 0, 0, 1, 0, 0, 0]) == b"H"


def test_round_trip():
    data = b"Hello, Cryptique!"
    assert bits_to_bytes(bytes_to_bits(data)) == data


def test_empty_input():
    assert bytes_to_bits(b"") == []
    assert bits_to_bytes([]) == b""


# ---------- embed and extract ----------

def test_embed_extract_text(tmp_path):
    src = tmp_path / "cover.png"
    out = tmp_path / "hidden.png"
    make_image(src)

    embed(str(src), b"Hello", str(out))

    assert extract(str(out)) == b"Hello"


def test_embed_extract_empty_message(tmp_path):
    src = tmp_path / "cover.png"
    out = tmp_path / "hidden.png"
    make_image(src)

    embed(str(src), b"", str(out))

    assert extract(str(out)) == b""


def test_embed_extract_binary_data(tmp_path):
    # every possible byte value, 0 to 255, to make sure nothing gets mangled
    data = bytes(range(256))
    src = tmp_path / "cover.png"
    out = tmp_path / "hidden.png"
    make_image(src, size=(40, 40))

    embed(str(src), data, str(out))

    assert extract(str(out)) == data


def test_pixels_change_by_at_most_one(tmp_path):
    src = tmp_path / "cover.png"
    out = tmp_path / "hidden.png"
    make_image(src)

    embed(str(src), b"Some secret text", str(out))

    before = Image.open(src).convert("RGB").tobytes()
    after = Image.open(out).convert("RGB").tobytes()
    assert all(abs(a - b) <= 1 for a, b in zip(before, after))


def test_original_image_is_not_modified(tmp_path):
    src = tmp_path / "cover.png"
    out = tmp_path / "hidden.png"
    make_image(src)
    original_bytes = src.read_bytes()

    embed(str(src), b"Hello", str(out))

    assert src.read_bytes() == original_bytes


def test_too_much_data_is_rejected(tmp_path):
    # a 20 x 20 image holds 1200 bits = 150 bytes, minus the 4-byte header
    src = tmp_path / "cover.png"
    out = tmp_path / "hidden.png"
    make_image(src)

    with pytest.raises(ValueError):
        embed(str(src), b"x" * 200, str(out))


def test_extract_from_image_without_hidden_data(tmp_path):
    # an all-white image has a 1 in every last bit, so the "length label"
    # reads as a huge number that cannot fit, and extract must refuse
    src = tmp_path / "plain.png"
    make_image(src, color=(255, 255, 255))

    with pytest.raises(ValueError):
        extract(str(src))



def test_extract_from_tiny_image(tmp_path):
    # a 3 x 3 image has only 27 values, fewer than the 32 the length label needs
    src = tmp_path / "tiny.png"
    make_image(src, size=(3, 3))

    with pytest.raises(ValueError):
        extract(str(src))


def test_image_capacity(tmp_path):
    src = tmp_path / "cover.png"
    make_image(src)                        # 20 x 20 = 1200 bits = 150 bytes
    assert image_capacity(str(src)) == 146   # minus the 4-byte header
