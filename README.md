# Cryptique

![Tests](https://github.com/Ghosty-01/Cryptique/actions/workflows/tests.yml/badge.svg)

A command-line toolkit for protecting data with a passphrase. It encrypts files using **scrypt** key derivation and **AES-256-GCM**, and it can hide the encrypted result inside a PNG image using **LSB steganography**. Use it as simple commands or as a full-screen interactive menu.

> Built as a learning and portfolio project. Day-by-day notes are in [`docs/LEARNING_LOG.md`](docs/LEARNING_LOG.md), and a full explanation of every module is in [`docs/CODE_WALKTHROUGH.md`](docs/CODE_WALKTHROUGH.md).

## Status

| Part | State |
|---|---|
| Cipher: passphrase to key (scrypt) | Done |
| Cipher: AES-256-GCM encrypt/decrypt | Done |
| CLI: `encrypt`, `decrypt` | Done |
| Stego: LSB embed/extract in PNG images | Done |
| CLI: `hide`, `reveal` (encrypt + embed pipeline) | Done |
| CLI: `capacity` (how much can an image hold) | Done |
| Interactive menu mode | Done |
| Passphrase strength warning | Done |
| Automated tests (pytest, 48 tests) | Done |
| Continuous integration (GitHub Actions) | Done |

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Ghosty-01/Cryptique.git
cd Cryptique
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

After this, the `cryptique` command is available whenever the virtual environment is active.

## Usage

### Interactive mode

![Cryptique menu](docs/menu.png)

```bash
cryptique
```

Running `cryptique` with no command opens a full-screen menu, like `htop` or `nano`. The terminal switches to its own screen, the banner appears at the top, and you choose an action:

```
   1) Encrypt a file
   2) Decrypt a file
   3) Hide a file in an image
   4) Reveal a file from an image
   5) Check how much an image can hold
   6) Quit
```

The menu asks for file names, suggests a default output name (press Enter to accept it), and asks before overwriting. A progress spinner shows while slow work runs, and results appear in colour. A mistake such as a missing file or a wrong passphrase shows an error and returns to the menu instead of closing the app. Quitting restores your terminal exactly as it was.

The commands below still work for scripting and one-off use.

### Encrypt and decrypt files

```bash
# Encrypt (asks for the passphrase twice)
cryptique encrypt notes.txt            # writes notes.txt.enc

# Decrypt
cryptique decrypt notes.txt.enc        # writes notes.txt.dec
cryptique decrypt notes.txt.enc -o notes_back.txt
```

### Hide a file inside an image

```bash
# Encrypt a file and hide it in a PNG
cryptique hide cover.png secret.txt -o cover_hidden.png

# Recover it
cryptique reveal cover_hidden.png -o secret_back.txt
```

### Check an image's capacity

```bash
cryptique capacity cover.png
```

Shows the raw capacity and the largest secret that will fit, after the overhead added by encryption.

### Options

| Option | Applies to | Meaning |
|---|---|---|
| `-o`, `--output` | encrypt, decrypt, hide, reveal | Where to write the result (required for `reveal`) |
| `--force` | encrypt, decrypt, hide, reveal | Overwrite the output file if it exists |
| `--no-banner` | all (place before the subcommand) | Hide the ASCII banner |

```bash
cryptique --no-banner encrypt notes.txt --force
```

Original files are never modified or deleted. Every command writes a new file.

## How it works

### Encryption

1. A random 16-byte **salt** is generated for every encryption.
2. **scrypt** turns your passphrase and the salt into a 32-byte key. It is deliberately slow and memory-hungry to make guessing attacks expensive.
3. **AES-256-GCM** encrypts the data with a random **nonce** and produces an authentication tag.
4. The output is laid out as: `salt | nonce | ciphertext + tag`.

The passphrase and the key are never stored. To decrypt, the tool reads the salt, re-derives the key from the passphrase you type, and verifies the tag. A wrong passphrase or a tampered file fails verification, and no output is produced.

**If you forget the passphrase, the data cannot be recovered.**

### Steganography (LSB)

Every pixel has three colour values (red, green, blue), each stored in 8 bits. Changing the last bit of a value shifts it by at most 1, which the eye cannot see. `hide` overwrites the last bit of consecutive colour values with the bits of your data.

1. The secret file is encrypted first, so what gets hidden looks like random noise.
2. A 4-byte header stores the length, so `reveal` knows where the data ends.
3. The length header and the encrypted bytes are written into the image's colour values, one bit per value.
4. The result is saved as a PNG, which stores every pixel exactly.

**Capacity** is `width x height x 3` bits. Encryption adds 44 bytes and the length header adds 4, so the largest secret is slightly smaller than the raw capacity. For example, a 3840 x 2160 image can hold about 3.1 MB. Use `cryptique capacity` to check an image before hiding. If the secret is too large, `hide` stops with an error.

### Limits

- Output must be **PNG**. JPEG is lossy and would destroy the hidden data, and so would resizing or re-saving the image as JPEG.
- LSB hiding is simple and can be detected with steganalysis tools. The real protection comes from the encryption layer underneath, not from the hiding.
- Whole files are read into memory, so very large files are not practical.
- The passphrase strength warning is a quick sanity check, not a full strength meter.

## Running the tests

```bash
pip install -e ".[dev]"
python -m pytest -v
```

The suite covers the cipher (round trips, wrong passphrase, tampering, no plaintext in the output), the steganography (round trips, pixel changes of at most 1, capacity limits), the shared actions, the command line and the full hide and reveal pipeline. Tests build their own small images, so they need no sample files. The same tests run automatically on Python 3.10, 3.12 and 3.14 for every push through GitHub Actions.

## Project layout

```
Cryptique/
├── .github/
│   └── workflows/
│       └── tests.yml     # runs the tests on every push
├── cryptique/
│   ├── __init__.py
│   ├── actions.py        # shared encrypt/decrypt/hide/reveal/capacity logic
│   ├── banner.py         # startup banner (stderr, terminal only)
│   ├── cipher.py         # AES-256-GCM encrypt/decrypt and file helpers
│   ├── cli.py            # argparse CLI and entry point
│   ├── interactive.py    # full-screen interactive menu
│   ├── kdf.py            # scrypt key derivation
│   ├── stego.py          # LSB embed/extract and capacity
│   └── ui.py             # shared rich console and progress spinner
├── docs/
│   ├── CODE_WALKTHROUGH.md
│   ├── LEARNING_LOG.md
│   └── menu.png
├── tests/
│   ├── test_actions.py
│   ├── test_cipher.py
│   ├── test_cli.py
│   ├── test_pipeline.py
│   └── test_stego.py
├── LICENSE
├── pyproject.toml
├── requirements.txt
└── README.md
```

## Notes on behavior

- The passphrase prompt is hidden and never appears in shell history.
- Encrypt and hide ask for the passphrase twice, because a typo would lock you out permanently.
- When you create a new passphrase, weak ones (short, digits only, very common) trigger a warning and a `[y/N]` question. Decrypting never asks.
- The banner and the progress spinner print to stderr, so piping or scripting the tool stays clean.
- Ctrl+C exits with a short "Cancelled." message and exit code 130. Inside the menu, Ctrl+C during an action cancels just that action.
- The interactive menu needs a real terminal. If input or output is piped, it exits with a hint to use a subcommand instead.

## Roadmap

- Passphrase-keyed pixel order, to scatter hidden bits across the image instead of filling it from the start
- Optional arrow-key menu
- A real passphrase strength meter
- Tests that drive the interactive menu loop

## License

MIT. See [LICENSE](LICENSE).
