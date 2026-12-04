import getpass
import os

from cryptique.cipher import encrypt, decrypt, encrypt_file, decrypt_file
from cryptique.stego import embed, extract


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
