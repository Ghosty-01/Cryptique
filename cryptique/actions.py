import getpass
import os

from cryptique.cipher import NONCE_SIZE, TAG_SIZE, encrypt, decrypt, encrypt_file, decrypt_file
from cryptique.kdf import SALT_SIZE
from cryptique.stego import embed, extract, image_capacity


class CryptiqueError(Exception):
    """A problem the user can fix: bad file, wrong passphrase, and so on."""


def prompt_passphrase(confirm=False):
    passphrase = getpass.getpass("Passphrase: ")
    if not passphrase:
        raise CryptiqueError("passphrase cannot be empty.")
    if confirm:
        again = getpass.getpass("Confirm passphrase: ")
        if passphrase != again:
            raise CryptiqueError("passphrases do not match.")
    return passphrase


def check_overwrite(path, force):
    if os.path.exists(path) and not force:
        raise CryptiqueError(f"{path} already exists. Use --force to overwrite.")


def require_file(path):
    if not os.path.isfile(path):
        raise CryptiqueError(f"file not found: {path}")


def encrypt_action(input_path, output=None, force=False):
    output = output or input_path + ".enc"
    require_file(input_path)
    check_overwrite(output, force)
    passphrase = prompt_passphrase(confirm=True)
    try:
        encrypt_file(input_path, output, passphrase)
    except OSError as e:
        raise CryptiqueError(str(e))
    return output


def decrypt_action(input_path, output=None, force=False):
    output = output or input_path.removesuffix(".enc") + ".dec"
    require_file(input_path)
    check_overwrite(output, force)
    passphrase = prompt_passphrase()
    try:
        decrypt_file(input_path, output, passphrase)
    except (ValueError, OSError) as e:
        raise CryptiqueError(str(e))
    return output


def hide_action(image, secret, output=None, force=False):
    output = output or os.path.splitext(image)[0] + "_hidden.png"
    if not output.lower().endswith(".png"):
        raise CryptiqueError("output must be a .png file (JPEG would destroy the hidden data).")
    require_file(image)
    require_file(secret)
    check_overwrite(output, force)
    passphrase = prompt_passphrase(confirm=True)
    try:
        with open(secret, "rb") as f:
            data = f.read()
        embed(image, encrypt(data, passphrase), output)
    except (ValueError, OSError) as e:
        raise CryptiqueError(str(e))
    return output


def reveal_action(image, output, force=False):
    require_file(image)
    check_overwrite(output, force)
    passphrase = prompt_passphrase()
    try:
        data = decrypt(extract(image), passphrase)
    except (ValueError, OSError) as e:
        raise CryptiqueError(str(e))
    with open(output, "wb") as f:
        f.write(data)
    return output





ENCRYPTION_OVERHEAD = SALT_SIZE + NONCE_SIZE + TAG_SIZE   # 44 bytes


def human_size(n):
    if n < 1024:
        return f"{n} bytes"
    exact = n
    for unit in ("KB", "MB", "GB"):
        n /= 1024
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit} ({exact:,} bytes)"



def capacity_action(image):
    """Return (raw capacity, largest secret you can hide) in bytes."""
    require_file(image)
    try:
        raw = image_capacity(image)
    except OSError as e:
        raise CryptiqueError(str(e))
    return raw, max(0, raw - ENCRYPTION_OVERHEAD)
