# Cryptique: Code Walkthrough

Every module in the project, with the complete code and a plain-language explanation of what each part does and why it is written that way.

Cryptique encrypts files with a passphrase (scrypt + AES-256-GCM), can hide the encrypted result inside a PNG image (LSB steganography), and works both as one-off commands and as a full-screen interactive menu. This walkthrough covers version 0.2.0.

---

## 1. How the pieces fit together

```
passphrase + random salt
        |
        |  kdf.py        scrypt turns it into a 32-byte key
        v
       key
        |
        |  cipher.py     AES-256-GCM encrypts the data
        v
salt | nonce | ciphertext + tag        <- the "blob"
        |
        |  stego.py      (optional) bury the blob in a PNG's pixels
        v
hidden.png
```

On top of that sits the user-facing layer:

```
cli.py  ----\
             >---->  actions.py  ---->  cipher.py + stego.py
interactive.py -/
```

- `cli.py` handles commands like `cryptique encrypt notes.txt`.
- `interactive.py` handles the full-screen menu.
- Both call the same functions in `actions.py`, so the logic exists once.
- `ui.py` holds the shared `rich` console and the progress spinner that both front ends use.
- `banner.py` draws the startup banner.

Around the code sit the supporting files: `pyproject.toml` (packaging), `tests/` (automated tests) and `.github/workflows/tests.yml` (runs those tests on GitHub for every push).

**Suggested reading order:** `kdf.py`, `cipher.py`, `stego.py`, `actions.py`, `cli.py`, `interactive.py`, `ui.py`, `banner.py`, `pyproject.toml`, the workflow file, then the tests.

**Project layout**

```
Cryptique/
├── .github/
│   └── workflows/
│       └── tests.yml
├── cryptique/
│   ├── __init__.py
│   ├── actions.py
│   ├── banner.py
│   ├── cipher.py
│   ├── cli.py
│   ├── interactive.py
│   ├── kdf.py
│   ├── stego.py
│   └── ui.py
├── tests/
│   ├── test_actions.py
│   ├── test_cipher.py
│   ├── test_cli.py
│   ├── test_pipeline.py
│   └── test_stego.py
├── docs/
│   ├── CODE_WALKTHROUGH.md
│   ├── LEARNING_LOG.md
│   └── menu.png
├── pyproject.toml
├── requirements.txt
├── LICENSE
└── README.md
```

---

## 2. `cryptique/kdf.py`: passphrase to key

```python
import os
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SALT_SIZE = 16   # 128 bits of randomness
KEY_SIZE = 32    # 256 bits, what AES-256 needs


def generate_salt() -> bytes:
    """Return a fresh random salt."""
    return os.urandom(SALT_SIZE)


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Turn a passphrase and salt into a 256-bit key using scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=2**15, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))
```

### What it does

AES needs a key of an exact length (32 bytes for AES-256), but people type short, guessable passphrases. A **KDF** (key derivation function) is the bridge: it takes the passphrase and deliberately does a lot of slow, memory-hungry work to produce a proper 32-byte key.

### Line by line

- **`SALT_SIZE = 16`**: the salt is 16 random bytes. **`KEY_SIZE = 32`**: the key is 32 bytes, which is 256 bits.
- **`os.urandom(SALT_SIZE)`** asks the operating system for cryptographically secure random bytes. Never use Python's `random` module for this, because it is predictable.
- **`Scrypt(salt=..., length=..., n=2**15, r=8, p=1)`** configures scrypt:
  - `n` is the cost factor. `2**15` is 32,768.
  - `r` is the block size, and `p` is the parallelism.
  - Memory used per attempt is roughly `128 x n x r` bytes, which here is about **32 MiB**. An attacker guessing passphrases must spend that memory and time on every single guess, which makes mass guessing impractical.
- **`passphrase.encode("utf-8")`** turns the text into bytes, because the KDF works on bytes.
- **`kdf.derive(...)`** returns the 32-byte key.

### Salt: why it exists

The salt is random and generated fresh for every encryption.

1. The same passphrase gives a different key every time, so two files encrypted with the same passphrase do not share a key.
2. It defeats precomputed attacks, where someone builds a huge table of passphrase-to-key results in advance. The table would be useless against a salt they have never seen.

The salt is **not secret**. It is stored right next to the ciphertext, because decryption needs it. Its job is uniqueness, not secrecy.

### Deterministic on purpose

The same passphrase and the same salt always produce the same key. That is how decryption works: read the salt back from the file, type the passphrase again, and the identical key is rebuilt.

---

## 3. `cryptique/cipher.py`: encrypt and decrypt

```python
import os
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptique.kdf import SALT_SIZE, derive_key, generate_salt

NONCE_SIZE = 12   # standard size for GCM
TAG_SIZE = 16     # authentication tag appended by AES-GCM


def encrypt(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt bytes with a passphrase. Returns salt + nonce + ciphertext."""
    salt = generate_salt()
    key = derive_key(passphrase, salt)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return salt + nonce + ciphertext


def decrypt(blob: bytes, passphrase: str) -> bytes:
    """Reverse of encrypt(). Raises ValueError if the data can't be verified."""
    if len(blob) < SALT_SIZE + NONCE_SIZE + TAG_SIZE:
        raise ValueError("Data is too short to be valid.")

    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = blob[SALT_SIZE + NONCE_SIZE:]

    key = derive_key(passphrase, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Decryption failed: wrong passphrase or corrupted data.")

def encrypt_file(in_path: str, out_path: str, passphrase: str) -> None:
    """Read a file, encrypt its contents, write the result to out_path."""
    data = Path(in_path).read_bytes()
    Path(out_path).write_bytes(encrypt(data, passphrase))


def decrypt_file(in_path: str, out_path: str, passphrase: str) -> None:
    """Read an encrypted file, decrypt it, write the plaintext to out_path."""
    blob = Path(in_path).read_bytes()
    Path(out_path).write_bytes(decrypt(blob, passphrase))
```

### The blob format

`encrypt` returns one chunk of bytes laid out like this:

```
| salt (16 bytes) | nonce (12 bytes) | ciphertext + tag (data length + 16 bytes) |
```

Nothing in it reveals the passphrase or the key. Everything needed to decrypt, apart from the passphrase, is stored in the blob.

### `encrypt`

1. Make a fresh random salt.
2. Derive the key from the passphrase and salt.
3. Make a fresh random **nonce**, a 12-byte number that must never repeat with the same key. Here both the key and the nonce are new every time.
4. `AESGCM(key).encrypt(nonce, plaintext, None)` encrypts. The `None` is the "associated data" slot, which we do not use. The result is the ciphertext with a 16-byte **authentication tag** attached at the end.
5. Return `salt + nonce + ciphertext`.

### AES-GCM: why this mode

GCM does two jobs at once: it **encrypts** and it **authenticates**. The tag is a fingerprint of the ciphertext made with the key. On decryption it is checked first. If the passphrase is wrong, the key is wrong and the tag does not match. If anyone changed even one bit of the data, the tag does not match either. So decryption either returns the exact original or fails loudly. It never returns garbage.

### `decrypt`

1. **Length check** first. A blob shorter than salt + nonce + tag cannot possibly be valid, so it is rejected with a clear message before anything else.
2. **Slice** the blob back into salt, nonce and ciphertext using the known sizes.
3. **Re-derive** the key from the typed passphrase and the stored salt.
4. **Decrypt and verify.** If the tag fails, the `cryptography` library raises `InvalidTag`.
5. `InvalidTag` is caught and re-raised as a plain **`ValueError`** with a friendly message. This keeps the library's own exception type private. The rest of the program only needs to know "a `ValueError` means the data could not be verified".

### The file helpers

`encrypt_file` and `decrypt_file` use `Path.read_bytes()` and `Path.write_bytes()`. In `decrypt_file`, the decryption happens **before** the output file is opened for writing, so a wrong passphrase never leaves an empty or partial file behind. A test proves this.

---

## 4. `cryptique/stego.py`: hiding bytes in an image

```python
from PIL import Image

HEADER_SIZE = 4   # 4 bytes to store the message length


def bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for i in range(7, -1, -1):      # most significant bit first
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def embed(image_path: str, data: bytes, output_path: str) -> None:
    img = Image.open(image_path).convert("RGB")

    # Put the length in front so the extractor knows where to stop
    payload = len(data).to_bytes(HEADER_SIZE, "big") + data
    bits = bytes_to_bits(payload)

    capacity = img.width * img.height * 3
    if len(bits) > capacity:
        raise ValueError("Image is too small to hide this much data.")

    # Flat list of colour values: r, g, b, r, g, b, ...
    flat = bytearray(img.tobytes())

    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit      # swap the last switch for our bit

    out = Image.frombytes("RGB", img.size, bytes(flat))
    out.save(output_path, format="PNG")


def extract(image_path: str) -> bytes:
    img = Image.open(image_path).convert("RGB")
    flat = img.tobytes()

    if len(flat) < HEADER_SIZE * 8:
        raise ValueError("No valid hidden data found in this image.")

    # 1. Read the label: the last switch of the first 32 values
    header_bits = [flat[i] & 1 for i in range(HEADER_SIZE * 8)]
    length = int.from_bytes(bits_to_bytes(header_bits), "big")

    # 2. Make sure the label makes sense for this image
    total_bits = (HEADER_SIZE + length) * 8
    if total_bits > len(flat):
        raise ValueError("No valid hidden data found in this image.")

    # 3. Read exactly that many bits after the label
    bits = [flat[i] & 1 for i in range(HEADER_SIZE * 8, total_bits)]
    return bits_to_bytes(bits)


def image_capacity(image_path: str) -> int:
    """Bytes of data an image can hold, after the 4-byte length header."""
    img = Image.open(image_path)
    return max(0, (img.width * img.height * 3) // 8 - HEADER_SIZE)
```

### The idea: LSB (least significant bit)

Encryption hides **what** a message says. Steganography hides **that a message exists**.

Every pixel has three colour values (red, green, blue), each from 0 to 255, stored as one byte. Think of a byte as a row of 8 light switches, each with a fixed value:

```
value:   128  64  32  16   8   4   2   1
switch:    0   1   0   0   1   0   0   0     = 64 + 8 = 72  (the letter "H")
```

The last switch is worth only 1. Flipping it changes a colour by at most 1 (say 200 to 201), which no human eye can see. LSB hiding overwrites only that last switch of each colour value with one bit of the secret.

### `bytes_to_bits` and `bits_to_bytes`

- `bytes_to_bits` reads each byte's switch row from left to right and writes down every 0 or 1. The trick `(byte >> i) & 1` slides the byte right by `i` places and looks at only the last bit. `i` counts from 7 down to 0, so the bits come out left to right.
- `bits_to_bytes` goes backwards: for every group of 8 bits, it builds the number by shifting what it has one place left and dropping the new bit into the empty spot: `(byte << 1) | bit`.
- Together they round-trip: bytes to bits and back gives the identical bytes.

### `embed`

1. Open the image and convert to RGB, so every pixel is exactly three numbers (some PNGs have transparency or palettes).
2. Build the **payload**: a 4-byte length label followed by the data. The extractor cannot tell where the secret ends, so the label says "the secret is N bytes long".
3. Turn the payload into bits.
4. **Capacity check.** The image can hold `width x height x 3` bits, one per colour value. If the payload is bigger, raise a `ValueError`. For example, a 3840 x 2160 image holds about 3.1 MB.
5. `img.tobytes()` gives all colour values in one flat row: red, green, blue, red, green, blue, and so on.
6. For each bit: `(flat[i] & 0xFE) | bit`. `0xFE` is `11111110`, so `& 0xFE` switches the last switch OFF and leaves the other seven alone. Then `| bit` sets it to our secret bit.
7. Build a new image from the changed bytes and save it as **PNG**. The original file is never modified.

### Why PNG only

PNG is lossless: it stores every value exactly. JPEG is lossy: it approximates pixel values to shrink the file, which scrambles the exact last bits and destroys the hidden data. Resizing the image does the same.

### `extract`

1. Read the image's flat colour values.
2. **Guard:** an image with fewer than 32 values cannot even hold the length label, so it is rejected with a clear message.
3. Read the **last switch** of the first 32 values (`flat[i] & 1`), rebuild the 4-byte length from them.
4. **Sanity check:** if that length would run past the end of the image, there is no valid hidden data here.
5. Read exactly that many more bits and turn them back into bytes.

### `image_capacity`

Reports how many bytes an image can hold, without hiding anything. Each colour value holds one bit, so the image holds `width x height x 3` bits. Dividing by 8 gives bytes, and the 4-byte length header is subtracted. `Image.open` is enough here because only the size matters, and `max(0, ...)` stops a tiny image from reporting a negative number. The `capacity` command and menu option 5 use it, and `actions.py` subtracts the 44 bytes of encryption overhead to get the largest secret that can really be hidden.

### A known limit

`extract` cannot always tell "no hidden data" from "an empty message". A solid image whose values are all even reads as a message of length 0. In the real pipeline the encryption layer catches this afterwards, because the extracted bytes fail authentication.

---

## 5. `cryptique/actions.py`: the shared logic

```python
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
```

### Why this file exists

The first version of the CLI handled errors with `sys.exit(...)`. That is fine for a command, but inside a menu it would close the whole app on the first typo. So the real work moved here, and problems are **raised** as a `CryptiqueError` instead of exiting:

- The command line (`cli.py`) catches it and exits with the message.
- The menu (`interactive.py`) catches it, prints the message and returns to the menu.

One copy of the logic, two front ends, and they can never drift apart.

### The helpers

- **`CryptiqueError`** is a custom exception meaning "a problem the user can fix". It is separate from real bugs, which should still show a traceback.
- **`prompt_passphrase`** uses `getpass`, which hides the typing and keeps the passphrase out of shell history. It rejects an empty passphrase. With `confirm=True` it asks twice, because a typo during encryption would lock the user out permanently. Decryption asks once, because a typo there is just a retry.
- **`passphrase_warnings`** is a quick sanity check on a *new* passphrase. It flags a passphrase that is on a short list of very common ones, is under 12 characters, is only digits, or uses three or fewer different characters. It returns a list of reasons, and an empty list means "looks fine".
- **`check_overwrite`** refuses to replace an existing file unless `force` is set, so nobody loses a file by accident.
- **`require_file`** checks the input exists before anything else happens.
- **`_busy`** is explained below, under the progress spinner.

### Warn, but never block

The strength check only runs when a passphrase is being **created** (encrypt and hide, the `confirm=True` path), never on decrypt. A weak passphrase prints a warning with a tip, and in a real terminal asks `Use it anyway? [y/N]`. Pressing Enter means no, and the action stops with a friendly error. When there is no terminal (for example under pytest), it only prints the warning and carries on, so scripts and tests keep working. It is a sanity check that catches the obvious mistakes, not a real strength meter. Libraries such as `zxcvbn` are far smarter.

### The four actions share one pattern

1. Work out the **default output name** (`.enc`, `.dec`, `_hidden.png`).
2. **Validate** the inputs: files exist, output is allowed.
3. **Check overwrite.**
4. **Only then ask for the passphrase**, so nobody types a passphrase for an operation that was going to fail anyway.
5. Do the work inside a `try`, converting `ValueError` and `OSError` into a `CryptiqueError`.
6. **Return the output path**, so the caller can print it.

### The progress spinner hook (`busy`)

Key derivation with scrypt is deliberately slow, and hiding in a large image takes a moment, so a silent pause can feel like a freeze. Each action accepts an optional `busy` argument: a function that takes a message and returns a context manager (something usable in a `with` block). The action wraps **only the slow work** in it, after the passphrase has been typed, because a spinner running during the prompt would draw over the user's typing.

- If the caller passes nothing, `_busy` returns `nullcontext()`, a context manager that does nothing. Tests and scripts are unaffected.
- `actions.py` never imports `rich` or anything about the screen. The front ends pass in the spinner, so the logic stays independent of how it is displayed.

### Details worth noticing

- `hide_action` reads the secret, **encrypts it first**, then embeds the encrypted bytes. The image only ever contains ciphertext, which looks like random noise, so the changed bits blend in and anyone who finds them still cannot read them.
- `reveal_action` extracts, then decrypts, and only **writes the output file after decryption succeeds**. A wrong passphrase leaves nothing behind.
- `hide_action` rejects non-`.png` output up front, because a JPEG would silently destroy the data.

### The capacity helpers

- **`ENCRYPTION_OVERHEAD`** is 44 bytes: the 16-byte salt, 12-byte nonce and 16-byte tag that encryption adds to every file.
- **`capacity_action`** asks `stego.image_capacity` how many bytes the image can hold, then subtracts the overhead to get the **largest secret you can actually hide**. It returns both numbers.
- **`human_size`** turns a byte count into something readable. For sizes of 1 KB or more it also shows the exact number of bytes, because 44 bytes disappears when 3,110,396 is rounded to "3.0 MB".

---

## 6. `cryptique/cli.py`: the command line

```python
import argparse
import sys

from cryptique.actions import (
    CryptiqueError,
    capacity_action,
    decrypt_action,
    encrypt_action,
    hide_action,
    human_size,
    reveal_action,
)
from cryptique.banner import show_banner
from cryptique.interactive import start
from cryptique.ui import busy


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cryptique",
        description="Encrypt files, and hide them inside images. "
                    "Run with no command to open the interactive menu.",
    )
    parser.add_argument("--no-banner", action="store_true", help="Hide the startup banner")
    sub = parser.add_subparsers(dest="command")

    enc = sub.add_parser("encrypt", help="Encrypt a file")
    enc.add_argument("input", help="Path of the file to encrypt")
    enc.add_argument("-o", "--output", help="Where to write the result")
    enc.add_argument("--force", action="store_true", help="Overwrite existing output")

    dec = sub.add_parser("decrypt", help="Decrypt a file")
    dec.add_argument("input", help="Path of the file to decrypt")
    dec.add_argument("-o", "--output", help="Where to write the result")
    dec.add_argument("--force", action="store_true", help="Overwrite existing output")

    hide = sub.add_parser("hide", help="Encrypt a file and hide it inside a PNG image")
    hide.add_argument("image", help="Cover image (PNG)")
    hide.add_argument("secret", help="File to hide")
    hide.add_argument("-o", "--output", help="Output PNG (default: <image>_hidden.png)")
    hide.add_argument("--force", action="store_true", help="Overwrite existing output")

    reveal = sub.add_parser("reveal", help="Extract and decrypt a file hidden in an image")
    reveal.add_argument("image", help="Image that contains hidden data")
    reveal.add_argument("-o", "--output", required=True, help="Where to write the revealed file")
    reveal.add_argument("--force", action="store_true", help="Overwrite existing output")

    cap = sub.add_parser("capacity", help="Show how much data an image can hide")
    cap.add_argument("image", help="Image to check")

    return parser


def run():
    args = build_parser().parse_args()

    if args.command is None:
        start(banner=not args.no_banner)
        return

    if not args.no_banner:
        show_banner()

    try:
        if args.command == "encrypt":
            out = encrypt_action(args.input, args.output, args.force, busy=busy)
            print(f"Encrypted -> {out}")
        elif args.command == "decrypt":
            out = decrypt_action(args.input, args.output, args.force, busy=busy)
            print(f"Decrypted -> {out}")
        elif args.command == "hide":
            out = hide_action(args.image, args.secret, args.output, args.force, busy=busy)
            print(f"Hidden -> {out}")
        elif args.command == "reveal":
            out = reveal_action(args.image, args.output, args.force, busy=busy)
            print(f"Revealed -> {out}")
        elif args.command == "capacity":
            raw, usable = capacity_action(args.image)
            print(f"Raw capacity:   {human_size(raw)}")
            print(f"Largest secret: {human_size(usable)}  (after encryption overhead)")
    except CryptiqueError as e:
        sys.exit(f"Error: {e}")


def main():
    try:
        run()
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
```

### `build_parser`: describing the commands

`argparse` reads what the user typed and turns it into an object.

- `ArgumentParser(prog="cryptique", ...)` is the top-level parser. The name and description appear in `--help`.
- `--no-banner` belongs to the main parser, so it goes **before** the subcommand: `cryptique --no-banner encrypt notes.txt`. `action="store_true"` makes it a simple on/off flag.
- `add_subparsers(dest="command")` creates the subcommands. `dest="command"` stores which one was chosen in `args.command`. It is **not** `required`, so running `cryptique` alone is allowed. That is the signal to open the menu.
- Each subcommand has its own arguments. A plain name like `input` is a required positional argument. `-o/--output` is optional. `--force` is an on/off flag. `reveal` marks `--output` as `required=True`, because there is no sensible default name for a revealed file.
- `capacity` takes just an image and has no output file, since it only reports numbers.

### `run`: the dispatcher

1. Parse the arguments.
2. If no command was given, open the interactive menu and return.
3. Otherwise show the banner (unless `--no-banner`), then call the matching action and print the result.
4. The four actions that do slow work are passed `busy=busy`, so a spinner shows while they work. `capacity` is instant and needs none.
5. A `CryptiqueError` becomes `sys.exit(f"Error: {e}")`. Passing a string to `sys.exit` prints it to stderr and exits with code 1.

The CLI contains almost no logic of its own. It only translates typed arguments into action calls. Results are printed with plain `print`, so the command-line output stays free of colour codes and is safe to use in scripts.

### `main`: the entry point

`main()` wraps `run()` and catches `KeyboardInterrupt` (Ctrl+C). Instead of a scary traceback, the user sees `Cancelled.` and the program exits with code **130**, the Unix convention for "terminated by Ctrl+C". The `if __name__ == "__main__"` block lets the file run with `python -m cryptique.cli`.

---

## 7. `cryptique/interactive.py`: the full-screen menu

```python
import os
import sys

from rich.markup import escape
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table

from cryptique.actions import (
    CryptiqueError,
    capacity_action,
    decrypt_action,
    encrypt_action,
    hide_action,
    human_size,
    reveal_action,
)
from cryptique.banner import show_banner
from cryptique.ui import busy, console

ENTER_ALT_SCREEN = "\033[?1049h"
LEAVE_ALT_SCREEN = "\033[?1049l"

MENU_ITEMS = [
    ("1", "Encrypt a file"),
    ("2", "Decrypt a file"),
    ("3", "Hide a file in an image"),
    ("4", "Reveal a file from an image"),
    ("5", "Check how much an image can hold"),
    ("6", "Quit"),
]


def clear_screen():
    print("\033[2J\033[H", end="", flush=True)


def draw_menu():
    table = Table.grid(padding=(0, 2))
    for key, label in MENU_ITEMS:
        table.add_row(f"[bold cyan]{key}[/]", label)
    panel = Panel(table, title="[bold]Menu[/]", border_style="cyan", padding=(1, 3), expand=False)
    console.print(Padding(panel, (0, 0, 0, 3)))
    console.print()


def success(message):
    console.print(f"\n   [bold green]✔[/] {message}")


def failure(message):
    console.print(f"\n   [bold red]✖ Error:[/] {escape(message)}")


def note(message):
    console.print(f"\n   [yellow]{escape(message)}[/]")


def pause():
    input("\n   Press Enter to return to the menu...")


def ask(prompt, default=None):
    """Ask for a value. Enter accepts the default, if there is one."""
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(f"   {prompt}{suffix}: ").strip().strip("'\"")
        if value:
            return value
        if default:
            return default


def confirm_overwrite(path):
    if not os.path.exists(path):
        return True
    answer = input(f"   {path} already exists. Overwrite? [y/N]: ")
    return answer.strip().lower() in ("y", "yes")


def do_encrypt():
    src = ask("File to encrypt")
    out = ask("Save as", src + ".enc")
    if not confirm_overwrite(out):
        note("Cancelled.")
        return
    print()
    result = encrypt_action(src, out, force=True, busy=busy)
    success(f"Encrypted -> [bold]{escape(result)}[/]")


def do_decrypt():
    src = ask("File to decrypt")
    out = ask("Save as", src.removesuffix(".enc") + ".dec")
    if not confirm_overwrite(out):
        note("Cancelled.")
        return
    print()
    result = decrypt_action(src, out, force=True, busy=busy)
    success(f"Decrypted -> [bold]{escape(result)}[/]")


def do_hide():
    image = ask("Cover image (PNG)")
    secret = ask("File to hide")
    out = ask("Save as", os.path.splitext(image)[0] + "_hidden.png")
    if not confirm_overwrite(out):
        note("Cancelled.")
        return
    print()
    result = hide_action(image, secret, out, force=True, busy=busy)
    success(f"Hidden -> [bold]{escape(result)}[/]")


def do_reveal():
    image = ask("Image with hidden data")
    out = ask("Save revealed file as")
    if not confirm_overwrite(out):
        note("Cancelled.")
        return
    print()
    result = reveal_action(image, out, force=True, busy=busy)
    success(f"Revealed -> [bold]{escape(result)}[/]")


def do_capacity():
    image = ask("Image to check")
    raw, usable = capacity_action(image)
    console.print(f"\n   Raw capacity:   [bold]{escape(human_size(raw))}[/]")
    console.print(f"   Largest secret: [bold green]{escape(human_size(usable))}[/]"
                  "  [dim](after encryption overhead)[/]")


ACTIONS = {"1": do_encrypt, "2": do_decrypt, "3": do_hide, "4": do_reveal, "5": do_capacity}


def run_action(action):
    print()
    try:
        action()
    except CryptiqueError as e:
        failure(str(e))
    except KeyboardInterrupt:
        console.print()
        note("Cancelled.")
    pause()


def start(banner=True):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("Interactive mode needs a terminal. "
                 "Use a subcommand instead, e.g. cryptique encrypt notes.txt")

    # Switch to the alternate screen, like htop, nano and vim do
    sys.stdout.write(ENTER_ALT_SCREEN)
    sys.stdout.flush()
    try:
        while True:
            clear_screen()
            if banner:
                show_banner()
            draw_menu()
            choice = input("   Choose an option: ").strip().lower()

            if choice in ("6", "q", "quit", "exit"):
                break
            elif choice in ACTIONS:
                run_action(ACTIONS[choice])
            else:
                note("Invalid choice. Pick a number from 1 to 6.")
                pause()
    except EOFError:        # Ctrl+D
        pass
    finally:
        # Always switch back, even on Ctrl+C or an unexpected error
        sys.stdout.write(LEAVE_ALT_SCREEN)
        sys.stdout.flush()

    console.print("[dim]Goodbye.[/]")
```

### ANSI escape codes

Strings starting with `\033` are instructions to the terminal, not text to display.

- `\033[2J` clears the screen. `\033[H` moves the cursor to the top-left.
- `\033[?1049h` switches to the **alternate screen**, a second blank screen. `\033[?1049l` switches back.

### The alternate screen

Programs like `htop`, `nano`, `vim` and `less` use it. Inside it there is no scrollback, so the earlier terminal content cannot be seen by scrolling up. When the program leaves, the terminal comes back exactly as it was. This is what makes Cryptique feel like its own application rather than a script that clears the screen. (Metasploit only clears the screen. The separate-screen feel comes from this feature.)

The switch back is in a **`finally`** block, so it happens even after Ctrl+C or an unexpected error. Otherwise the user's terminal could be left stuck. If that ever happens, typing `reset` fixes it.

### `flush=True`: a bug that taught something

Python holds printed text in a **buffer** and only sends it out on a newline or when told to. The clear command is printed with `end=""`, so it has no newline and sits in the buffer. The banner goes to stderr, which is not held back, so it appeared first. Then the buffered clear fired together with the menu and wiped the banner. `flush=True` forces the clear command out immediately, which fixes the order.

### Styling with `rich`

`rich` is a library for coloured, formatted terminal output. The menu uses four of its pieces:

- **Markup**: text such as `[bold cyan]1[/]` means "print this in bold cyan, then reset". `[/]` closes the most recent style.
- **`Table.grid`** lays out the numbers and labels in neat columns with no borders.
- **`Panel`** draws the cyan box around the table, with a title. `expand=False` makes the box only as wide as its content.
- **`Padding`** indents the box by three spaces so it lines up with the prompts below it.

### `escape`: why user text is wrapped in it

Rich treats anything in square brackets as a formatting command. A file called `[1].txt`, or an error message that happens to contain brackets, would be swallowed or cause a crash. `escape(...)` turns the brackets into plain text. Every piece of user-controlled text, such as file names, error messages and sizes, goes through it before being printed. Only our own fixed strings carry markup.

### The three message helpers

- **`success`** prints a green tick.
- **`failure`** prints a red cross and `Error:` followed by the message.
- **`note`** prints a yellow message, used for "Cancelled." and "Invalid choice".

Keeping them in three small functions means the colours are decided in one place.

### The other helpers

- **`pause`** waits for Enter so a message stays readable before the screen is cleared again.
- **`ask`** asks a question. Pressing Enter accepts the suggested default. `.strip("'\"")` removes quotes, because dragging a file into a terminal pastes its path wrapped in quotes.
- **`confirm_overwrite`** asks `[y/N]` (the capital N means "No" is the default). Once the user agrees, the action is called with `force=True`.

### The `do_` functions

Each one asks questions, then calls the matching function from `actions.py`. The slow ones pass `busy=busy`, so a spinner shows while the work runs. They contain no encryption logic of their own, and they do **not** catch errors. They let a `CryptiqueError` rise to `run_action`. `do_capacity` just prints two numbers, with the usable size in bold green.

### Dispatch with a dictionary

`ACTIONS = {"1": do_encrypt, ...}` maps each menu choice to a function. `ACTIONS[choice]` looks up the function and `run_action` calls it. Adding a new menu item means one new function, one new dictionary entry and one new line in `MENU_ITEMS`. Quit is not in the dictionary, because it is handled directly by the loop.

### `run_action`: errors don't close the app

It runs the action inside a `try`. A `CryptiqueError` prints a red `Error: ...` and the menu comes back. Ctrl+C during an action cancels just that action. Either way `pause()` runs, so the message can be read.

### `start`: the main loop

1. **The `isatty()` guard.** A menu needs a real person at a real terminal. If input or output is piped or scripted, the program exits with a hint to use a subcommand.
2. Switch to the alternate screen.
3. `while True`: clear, draw the banner and menu, read a choice. Quit (`6`, `q`, `quit` or `exit`) breaks the loop, a valid number runs an action, anything else shows "Invalid choice".
4. `except EOFError` handles Ctrl+D as a quiet exit.
5. `finally` always leaves the alternate screen.
6. `Goodbye.` is printed **after** leaving, so it stays visible in the normal terminal.

---

## 8. `cryptique/ui.py`: the shared console and spinner

```python
from rich.console import Console

console = Console()                       # normal output
_status_console = Console(stderr=True)    # progress goes to stderr, keeping stdout clean


def busy(message):
    """Show an animated spinner with a message while slow work runs."""
    return _status_console.status(f"[cyan]{message}[/]", spinner="dots")
```

### What it does

A tiny module with one job: give both front ends the same `rich` objects.

- **`console`** is the object the menu prints through. It decides whether the terminal supports colour and handles the styling markup.
- **`_status_console`** is a second console that writes to **stderr**. The spinner uses it, so progress animation never mixes into normal output. Running `cryptique encrypt notes.txt > log.txt` would never capture spinner frames.
- **`busy(message)`** returns a spinner "status" for the given message. A status is a context manager, so it works in a `with` block: the spinner animates while the block runs and disappears when it ends. This is the function passed into the actions as `busy=busy`.

### Good to know

- When the output is not a real terminal (a pipe, a file, or pytest), `rich` does not animate and prints nothing for the spinner, so scripts and tests stay clean.
- Rich automatically colours things that look like numbers. If you prefer only the colours you set yourself, create the console with `Console(highlight=False)`.
- Keeping this in its own module avoids a circular import: both `cli.py` and `interactive.py` need these objects, and neither should import the other for them.

---

## 9. `cryptique/banner.py`: the startup banner

```python
import sys

BANNER = r"""
   ______                 __  _
  / ____/______  ______  / /_(_)___ ___  _____
 / /   / ___/ / / / __ \/ __/ / __ `/ / / / _ \
/ /___/ /  / /_/ / /_/ / /_/ / /_/ / /_/ /  __/
\____/_/   \__, / .___/\__/_/\__, /\__,_/\___/
          /____/_/             /_/
"""

TAGLINE = "scrypt + AES-256-GCM  |  encrypt files with a passphrase"

BOLD = "\033[1m"
CREDIT = "Created by"
AUTHOR = "Ghosty"

CYAN = "\033[96m"
DIM = "\033[2m"
RESET = "\033[0m"


def show_banner():
    # Only show in an interactive terminal, and keep stdout clean
    if not sys.stderr.isatty():
        return
    print(f"{CYAN}{BANNER}{RESET}", file=sys.stderr)
    print(f"   {DIM}{TAGLINE}{RESET}", file=sys.stderr)
    print(f"   {DIM}{CREDIT}{RESET} {BOLD}{CYAN}{AUTHOR}{RESET}\n", file=sys.stderr)
```

- **The art** was generated with `figlet -f slant`, not typed by hand.
- **`r"""..."""` is a raw string.** The art is full of backslashes, and without the `r` Python would treat sequences like `\ ` as escape characters and mangle the drawing.
- **Colour codes** are more ANSI escapes: `\033[96m` bright cyan, `\033[2m` dim, `\033[1m` bold, and `\033[0m` resets everything. Every coloured piece ends with `RESET`, so the colour does not leak into the rest of the terminal.
- **`sys.stderr.isatty()`** is true only when a person is looking at a real terminal. If output is piped or scripted, the banner is skipped.
- **The banner prints to stderr, not stdout**, so it never mixes into real output. `cryptique ... > file.txt` would never capture the art.

---

## 10. `pyproject.toml`: packaging

```toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "cryptique"
version = "0.2.0"
description = "Encrypt and decrypt files with a passphrase (scrypt + AES-256-GCM)."
readme = "README.md"
requires-python = ">=3.10"
dependencies = [
    "cryptography",
    "pillow",
    "rich",
]

[project.optional-dependencies]
dev = ["pytest"]

[project.scripts]
cryptique = "cryptique.cli:main"

[tool.setuptools]
packages = ["cryptique"]
```

- **`[build-system]`** tells pip which tool builds the package (setuptools).
- **`[project]`** is the package's identity. `version = "0.2.0"` is the release number, and the Git tag for a release should match it. `requires-python = ">=3.10"` matches the Python versions the automated tests actually run on.
- **`dependencies`** are installed automatically with the package: `cryptography` for scrypt and AES-GCM, `pillow` for reading and writing images, and `rich` for the coloured menu and spinner.
- **`[project.optional-dependencies]`** defines a `dev` group containing `pytest`. `pip install -e ".[dev]"` installs the project plus the test tools. Normal users never need them.
- **`[project.scripts]`** is the key part: `cryptique = "cryptique.cli:main"` creates a command called `cryptique` that calls the `main` function in `cryptique/cli.py`. That is why `main()` exists as its own function.
- **`[tool.setuptools] packages`** lists exactly what to ship, so folders like `docs/` and `tests/` are not mistaken for packages.

**Editable install:** `pip install -e .` installs the project in "editable" mode. The command runs the real source files, so any edit takes effect immediately without reinstalling. After adding a new dependency to this file, run it again so the new library is installed.

**Keep `requirements.txt` in step:** it should list the same libraries as `dependencies`, otherwise someone installing from it would be missing one.

---

## 11. `.github/workflows/tests.yml`: automatic testing

```yaml
name: Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        python-version: ["3.10", "3.12", "3.14"]
    steps:
      - uses: actions/checkout@v5
      - name: Set up Python ${{ matrix.python-version }}
        uses: actions/setup-python@v6
        with:
          python-version: ${{ matrix.python-version }}
          cache: pip
      - name: Install the project and test tools
        run: |
          python -m pip install --upgrade pip
          pip install -e ".[dev]"
      - name: Run the tests
        run: python -m pytest -v
```

### What it does

This is **continuous integration (CI)**: GitHub runs the test suite on its own machines every time code is pushed, so a break is noticed immediately, even if it was missed locally.

- **`on: [push, pull_request]`** is the trigger: any push, and any pull request.
- **`strategy.matrix`** runs the whole job once per listed Python version, here three times, so the project is proven to work on 3.10, 3.12 and 3.14.
- **`actions/checkout`** downloads the repository's code onto the GitHub machine.
- **`actions/setup-python`** installs the requested Python version. `cache: pip` keeps downloaded packages for faster later runs.
- **`pip install -e ".[dev]"`** is the same install command used locally, so GitHub gets the project's dependencies, including `rich`, straight from `pyproject.toml`. If a dependency is missing from `pyproject.toml`, the CI run fails with an import error, which is exactly the kind of mistake it exists to catch.
- **`python -m pytest -v`** runs all the tests. Any failing test marks the whole run red.

YAML is strict about spacing: use spaces, never tabs, and keep the indentation exactly as shown.

### The status badge

On GitHub, the Actions tab, then the workflow, then the three-dot menu, then **Create status badge** generates a Markdown line like this for the README:

```markdown
![Tests](https://github.com/<username>/<repo>/actions/workflows/tests.yml/badge.svg)
```

It shows a green "passing" or red "failing" label, updated automatically after every run.

---

## 12. The tests

Run them all with `python -m pytest`. Each test is a small function whose name starts with `test_`. It runs the code with a known input and uses `assert` to check the result. Tests use `tmp_path` (a fresh temporary folder per test, deleted afterwards), and build their own small images with Pillow, so they need no sample files.

**Test count: 48**

| File | Tests |
|---|---|
| `test_stego.py` | 13 |
| `test_cipher.py` | 11 |
| `test_pipeline.py` | 3 |
| `test_actions.py` | 16 |
| `test_cli.py` | 5 |

The same tests run automatically on GitHub for every push (see section 11).

### `tests/test_stego.py`

```python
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
```

What it proves: the bit conversion is correct, hidden data survives a round trip (text, an empty message, and all 256 possible byte values), pixels never change by more than 1, the original image is never touched, and bad inputs (too much data, no hidden data, a tiny image) raise errors instead of crashing. `pytest.raises(ValueError)` passes only if that error really happens.

### `tests/test_cipher.py`

```python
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
```

What it proves: these tests back up the security claims. A wrong passphrase fails, a single flipped bit is detected (GCM authentication), the plaintext never appears in the output, the same input encrypts differently every time (fresh salt and nonce), and a failed decryption leaves no partial file behind.

### `tests/test_pipeline.py`

```python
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
```

What it proves: the whole chain works without the CLI: encrypt, embed, extract, decrypt returns the original, and the failure cases fail properly.

### `tests/test_actions.py`

```python
from contextlib import contextmanager

import pytest
from PIL import Image

from cryptique.actions import (
    CryptiqueError,
    capacity_action,
    decrypt_action,
    encrypt_action,
    hide_action,
    passphrase_warnings,
    reveal_action,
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


# ---------- capacity, passphrase warnings, progress hook ----------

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
```

What it proves: the shared logic behaves correctly: default output names, overwrite protection (refused without `force`, allowed with it), empty and mismatched passphrases, wrong passphrase on decrypt and reveal leaving no file behind, non-PNG output rejected, and missing files reported.

**`monkeypatch`** is a pytest tool that swaps something out for one test and restores it afterwards. Here it replaces `getpass.getpass` with a fake that returns a fixed passphrase, so no keyboard is needed. `iter([...])` with `next(...)` makes the fake return "one" the first time and "two" the second, which simulates a typo in the confirmation prompt.

The later tests in this file cover the newer features:

- **`test_capacity_matches_what_hide_accepts`** is the important one. It proves the number the `capacity` command reports is exactly the largest secret `hide` accepts, and that one byte more is rejected.
- **The passphrase warning tests** check that obviously weak passphrases produce warnings and a strong one produces none.
- **`test_busy_indicator_wraps_the_slow_work`** passes a fake spinner (a small context manager that records its message) and checks the action called it with the right text. It proves the progress hook works without needing a real screen. `@contextmanager` turns a function with a single `yield` into something usable in a `with` block.

### `tests/test_cli.py`

```python
import sys

import pytest
from PIL import Image

from cryptique import cli
from cryptique.interactive import start


def run_cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["cryptique", "--no-banner", *args])
    cli.run()


def test_cli_encrypt_creates_file(tmp_path, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "pass")
    src = tmp_path / "a.txt"
    src.write_text("hello")

    run_cli(monkeypatch, "encrypt", str(src))

    assert (tmp_path / "a.txt.enc").exists()


def test_cli_error_exits_with_message(tmp_path, monkeypatch):
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, "encrypt", str(tmp_path / "nope.txt"))

    assert str(exc.value.code).startswith("Error:")


def test_cli_unknown_command_is_rejected(monkeypatch):
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, "explode")


def test_cli_capacity_prints_sizes(tmp_path, monkeypatch, capsys):
    img = tmp_path / "cover.png"
    Image.new("RGB", (20, 20), (1, 2, 3)).save(img, format="PNG")

    run_cli(monkeypatch, "capacity", str(img))

    assert "102 bytes" in capsys.readouterr().out


def test_menu_refuses_to_run_without_a_terminal():
    # under pytest there is no real terminal, so the menu must refuse to open
    with pytest.raises(SystemExit):
        start()
```

What it proves: the real argument parsing works end to end (a fake `sys.argv` is set, then `cli.run()` is called), errors become a clean `Error: ...` exit, an unknown command is rejected, and the `isatty()` guard stops the menu from opening without a real terminal. The menu loop itself needs a real keyboard and screen, so it is tested by hand.

---

## 13. Commands used while building

**Setup**

```
python3 -m venv .venv
source .venv/bin/activate
pip install -e .            # editable install of the project
pip install -e ".[dev]"     # plus pytest
```

**Running the tool**

```
cryptique                                   # interactive menu
cryptique encrypt notes.txt
cryptique decrypt notes.txt.enc -o notes_back.txt
cryptique hide cover.png secret.txt -o cover_hidden.png
cryptique reveal cover_hidden.png -o secret_back.txt
cryptique capacity cover.png                 # how much can this image hide?
cryptique --no-banner encrypt notes.txt --force
python -m cryptique.cli encrypt notes.txt   # run without the installed command
```

**Testing**

```
python -m pytest            # run everything
python -m pytest -v         # one line per test
python -m pytest -x         # stop at the first failure
python -m pytest tests/test_cipher.py       # one file
```

**Inspecting and generating**

```
xxd notes.txt.enc | head                    # look at the raw bytes of a file
grep "def " cryptique/cipher.py             # list the functions in a file
figlet -f slant CRYPTIQUE                   # generate the banner art
```

**Git**

```
git status
git add <files>
git commit -m "message"
git push
git tag -a v0.2.0 -m "Release v0.2.0"     # mark a release
git push origin v0.2.0
git rm --cached <file>      # stop tracking a file without deleting it
```

---

## 14. Glossary

| Term | Meaning |
|---|---|
| **KDF** | Key derivation function. Turns a passphrase into a proper fixed-length key, slowly on purpose. |
| **scrypt** | The KDF used here. It needs a lot of time and memory per guess, which makes guessing attacks expensive. |
| **Salt** | Random, non-secret bytes mixed into the KDF so the same passphrase gives a different key every time. |
| **Nonce** | A number used once per encryption. It must never repeat with the same key. |
| **AES-256-GCM** | A cipher that both encrypts and authenticates, so tampering and wrong keys are detected. |
| **Tag** | The 16-byte fingerprint GCM adds to the ciphertext and checks during decryption. |
| **Blob** | Our data format: salt, nonce, then ciphertext and tag. |
| **Steganography** | Hiding the existence of a message. |
| **LSB** | Least significant bit, the last switch of a byte. Changing it alters a value by at most 1. |
| **Capacity** | How much an image can hold: width x height x 3 bits. |
| **Lossless / lossy** | PNG keeps every pixel exactly. JPEG approximates them and would destroy the hidden bits. |
| **Header** | The 4-byte length label stored in front of the hidden data. |
| **ANSI escape code** | Special text (starting with `\033`) that the terminal interprets as a command, such as clear screen or colour. |
| **Alternate screen** | A second terminal screen with no scrollback, used by htop, nano and vim. |
| **Buffer / flush** | Python holds output in memory before sending it. Flushing forces it out immediately. |
| **Entry point** | The setting that turns a function into an installed command. |
| **Editable install** | `pip install -e .`, where the command runs your live source files. |
| **monkeypatch** | A pytest tool that temporarily replaces something for one test. |
| **CI (continuous integration)** | Running the tests automatically on every push. Here it is done by GitHub Actions. |
| **Matrix** | A CI setting that repeats the same job for several values, such as three Python versions. |
| **Badge** | A small status image in the README that shows whether the latest CI run passed. |
| **rich** | A library for coloured, formatted terminal output: panels, tables, spinners. |
| **Markup escape** | Making square brackets in user text print literally instead of being read as `rich` styling. |
| **Context manager** | Something used in a `with` block that does setup and cleanup around the code inside it, such as a spinner. |
| **Overhead** | The 44 extra bytes encryption adds to every file: salt, nonce and tag. |
| **Semantic version tag** | A release marker like `v0.2.0` in Git that matches the version in `pyproject.toml`. |

---

## 15. Known limits

1. **LSB hiding is detectable.** Simple analysis tools can spot it. The real protection comes from the encryption layer underneath, not from the hiding.
2. **PNG only.** Converting to JPEG, resizing or heavily editing the image destroys the hidden data.
3. **Whole files in memory.** The tool reads each file fully into memory, so very large files are not practical.
4. **"No hidden data" versus "empty message".** `extract` cannot always tell them apart. The encryption layer catches it afterwards.
5. **The original file is never deleted.** Encrypting or hiding creates a new file and leaves the plaintext in place. Deleting a file is not a secure wipe on modern disks, so this is deliberate.
6. **A forgotten passphrase cannot be recovered.** There is no reset and no backdoor, which is exactly what makes the encryption secure.
7. **Bits are hidden in plain order.** They fill the image from the first colour value onwards. A planned upgrade is a passphrase-keyed order that scatters them across the image, making the hiding harder to spot.
8. **The passphrase check is basic.** It catches common passphrases, short ones and obvious patterns, but it is not a real strength meter.
9. **The menu loop is tested by hand.** The shared actions, the command line and the no-terminal guard are covered by automated tests, but the interactive loop needs a real keyboard and screen.
