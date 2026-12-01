# Cryptique

A command-line toolkit for protecting data with a passphrase. The cipher half is complete: it encrypts and decrypts files using **scrypt** key derivation and **AES-256-GCM**. Steganography (hiding data inside images) is planned next.

> Built as a learning and portfolio project. Day-by-day notes are in [`docs/LEARNING_LOG.md`](docs/LEARNING_LOG.md).

## Status

| Part | State |
|---|---|
| Cipher: passphrase to key (scrypt) | Done |
| Cipher: AES-256-GCM encrypt/decrypt | Done |
| CLI (`encrypt`, `decrypt`) | Done |
| Stego: LSB embed/extract in images | Planned |
| Secure: combined encrypt + embed pipeline | Planned |

## Install

Requires Python 3.9 or newer.

```bash
git clone https://github.com/Ghosty-01/Cryptique.git
cd Cryptique
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

After this, the `cryptique` command is available whenever the virtual environment is active.

## Usage

```bash
# Encrypt (asks for the passphrase twice)
cryptique encrypt notes.txt            # writes notes.txt.enc

# Decrypt
cryptique decrypt notes.txt.enc        # writes notes.txt.dec
cryptique decrypt notes.txt.enc -o notes_back.txt

# Overwrite an existing output file
cryptique encrypt notes.txt --force

# Hide the startup banner
cryptique --no-banner encrypt notes.txt
```

| Option | Applies to | Meaning |
|---|---|---|
| `-o`, `--output` | encrypt, decrypt | Where to write the result |
| `--force` | encrypt, decrypt | Overwrite the output file if it exists |
| `--no-banner` | all (place before the subcommand) | Hide the ASCII banner |

The original file is never modified or deleted. Encrypting creates a new file next to it.

## How it works

1. A random 16-byte **salt** is generated for every encryption.
2. **scrypt** turns your passphrase and the salt into a 32-byte key. It is deliberately slow and memory-hungry to make guessing attacks expensive.
3. **AES-256-GCM** encrypts the data with a random **nonce** and produces an authentication tag.
4. The output file is laid out as: `salt | nonce | ciphertext + tag`.

The passphrase and the key are never stored. To decrypt, the tool reads the salt from the file, re-derives the key from the passphrase you type, and verifies the tag. A wrong passphrase or a tampered file fails verification, and no output is produced.

**If you forget the passphrase, the data cannot be recovered.**

## Project layout

```
Cryptique/
├── cryptique/
│   ├── __init__.py
│   ├── banner.py     # startup banner (stderr, terminal only)
│   ├── cipher.py     # AES-256-GCM encrypt/decrypt and file helpers
│   ├── cli.py        # argparse CLI and entry point
│   └── kdf.py        # scrypt key derivation
├── docs/
│   └── LEARNING_LOG.md
├── pyproject.toml
├── requirements.txt
└── README.md
```

## Notes on behavior

- The passphrase prompt is hidden and never appears in shell history.
- The banner prints to stderr and only in an interactive terminal, so piping or scripting the tool stays clean.
- Ctrl+C exits with a short "Cancelled." message and exit code 130.

## Roadmap

- `stego` subcommands: embed and extract data in images using LSB
- `secure` subcommand: encrypt, then embed, in one step
- Tests for the cipher and CLI

## License

Not yet chosen.
