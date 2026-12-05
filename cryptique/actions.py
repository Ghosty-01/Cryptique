import getpass
import os
import sys
from contextlib import nullcontext

from cryptique.cipher import NONCE_SIZE, TAG_SIZE, encrypt, decrypt, encrypt_file, decrypt_file
from cryptique.kdf import SALT_SIZE
from cryptique.stego import embed, extract, image_capacity


class CryptiqueError(Exception):
    """A problem the user can fix: bad file, wrong passphrase, and so on."""


COMMON_PASSPHRASES = {
    "password", "passw0rd", "123456", "12345678", "123456789", "qwerty",
    "letmein", "admin", "welcome", "iloveyou", "abc123", "secret", "pass",
    "test", "cryptique",
}


def passphrase_warnings(passphrase):
    """Return a list of reasons a passphrase looks weak (empty if it looks fine)."""
    warnings = []
    if passphrase.lower() in COMMON_PASSPHRASES:
        warnings.append("it is a very common passphrase")
    if len(passphrase) < 12:
        warnings.append("it is shorter than 12 characters")
    if passphrase.isdigit():
        warnings.append("it contains only digits")
    if len(set(passphrase)) <= 3:
        warnings.append("it uses very few different characters")
    return warnings


def prompt_passphrase(confirm=False):
    passphrase = getpass.getpass("Passphrase: ")
    if not passphrase:
        raise CryptiqueError("passphrase cannot be empty.")
    if confirm:
        again = getpass.getpass("Confirm passphrase: ")
        if passphrase != again:
            raise CryptiqueError("passphrases do not match.")

        warnings = passphrase_warnings(passphrase)
        if warnings:
            print(f"\nWarning: weak passphrase, {'; '.join(warnings)}.", file=sys.stderr)
            print("Tip: several random words, like blue-tractor-lantern-moss, "
                  "beat a short complicated password.", file=sys.stderr)
            if sys.stdin.isatty():
                answer = input("Use it anyway? [y/N]: ")
                if answer.strip().lower() not in ("y", "yes"):
                    raise CryptiqueError("cancelled: choose a stronger passphrase.")
    return passphrase


def check_overwrite(path, force):
    if os.path.exists(path) and not force:
        raise CryptiqueError(f"{path} already exists. Use --force to overwrite.")


def require_file(path):
    if not os.path.isfile(path):
        raise CryptiqueError(f"file not found: {path}")


def _busy(busy, message):
    """Wrap slow work in a progress indicator, if the caller supplied one."""
    return busy(message) if busy else nullcontext()


def encrypt_action(input_path, output=None, force=False, busy=None):
    output = output or input_path + ".enc"
    require_file(input_path)
    check_overwrite(output, force)
    passphrase = prompt_passphrase(confirm=True)
    try:
        with _busy(busy, "Encrypting..."):
            encrypt_file(input_path, output, passphrase)
    except OSError as e:
        raise CryptiqueError(str(e))
    return output


def decrypt_action(input_path, output=None, force=False, busy=None):
    output = output or input_path.removesuffix(".enc") + ".dec"
    require_file(input_path)
    check_overwrite(output, force)
    passphrase = prompt_passphrase()
    try:
        with _busy(busy, "Decrypting..."):
            decrypt_file(input_path, output, passphrase)
    except (ValueError, OSError) as e:
        raise CryptiqueError(str(e))
    return output


def hide_action(image, secret, output=None, force=False, busy=None):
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
        with _busy(busy, "Encrypting and hiding..."):
            embed(image, encrypt(data, passphrase), output)
    except (ValueError, OSError) as e:
        raise CryptiqueError(str(e))
    return output


def reveal_action(image, output, force=False, busy=None):
    require_file(image)
    check_overwrite(output, force)
    passphrase = prompt_passphrase()
    try:
        with _busy(busy, "Extracting and decrypting..."):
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
