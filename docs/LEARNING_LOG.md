# Learning Log

## Day 1: Project setup

- Built: project folder, git repo, Python venv, .gitignore, requirements.txt, SSH connection to GitHub, first push
- Why: a venv isolates dependencies from system Python; .gitignore keeps generated files and test secrets out of the repo; SSH uses a key pair so no secret travels over the network

### Confusing / went wrong
- "Author identity unknown": git stamps every commit with a name and email and won't guess them
- "not a git repository": I was running git outside the project folder; use pwd to check
- GH007 push rejected: GitHub blocks pushes that expose a private email. Fixed with the noreply address and `git commit --amend --reset-author`. Rewriting history is only safe before the commits are shared.

### Concepts learned
- What `python3 -m venv .venv` does
- SSH: private key stays on my machine, public key goes to GitHub
- Host fingerprint check on first connection protects against impersonation

### Next
- cipher module: passphrase -> key (KDF), then AES-GCM encrypt/decrypt




## Day 2: Key derivation (KDF)

- Built: `cryptique/kdf.py` with `generate_salt()` and `derive_key()` using scrypt
- Why: a passphrase is a weak secret, so it can't be used as an encryption key directly. A KDF turns it into a 256-bit key and makes every guess expensive for an attacker.

### Concepts learned
- **KDF:** I pay the cost once (about 0.22 s). An attacker pays it for every guess.
- **Salt:** random, stored openly next to the encrypted data. It makes keys unique per file, so cracking work and precomputed tables can't be reused. It is not secret, and it doesn't fix a weak or reused passphrase.
- **scrypt is memory-hard** (about 32 MB per guess), which blunts GPU attacks.
- **Experiment results:** same salt + same passphrase gives the same key. A different salt gives a different key. That's why the salt must be stored with the file.
- **Speed gap:** SHA-256 did about 1,206,695 guesses/sec versus scrypt at about 4.5/sec, roughly 268,000x slower for the attacker.

### Confusing / went wrong
- I thought the salt had to be secret. Wrong: the attacker can see it. The secret is the passphrase.
- I first thought we could "change the encryption" while an attacker was guessing. Wrong: theft is offline, so protection has to be built into the file in advance.
- Unsure where to put `__init__.py`: the repo folder holds project files, and the code goes in a `cryptique/` package folder inside it.
- SSH warning "REMOTE HOST IDENTIFICATION HAS CHANGED": the host key for that IP differed from the saved one. Verify the fingerprint on the real machine before removing the old entry with `ssh-keygen -R`.
- Learned that an SSH private key without a passphrase is usable by anyone who copies it. Can add one with `ssh-keygen -p`.

### Next
- AES-GCM encryption in the cipher module. Open question: why do we need both a salt and a nonce?





## Day 3: AES-GCM encryption (cipher module)

- Built: `cryptique/cipher.py` with `encrypt()`, `decrypt()`, `encrypt_file()` and `decrypt_file()`
- File format: `[salt 16 bytes][nonce 12 bytes][ciphertext + 16-byte tag]`, so every encrypted file adds 44 bytes of overhead

### Concepts learned
- **Salt vs nonce:** the salt feeds the KDF (before the key exists) and makes the key unique per file. The nonce feeds AES-GCM (after the key exists) and makes each encryption unique. Neither is secret. Reusing a nonce with the same key breaks GCM.
- **Authenticated encryption:** the tag is computed from the key, nonce and ciphertext. Any change to the data makes verification fail, and GCM returns nothing instead of garbage. This is why GCM beats plain AES-CBC.
- **Experiments:** round trip works. Wrong passphrase is rejected. A flipped bit in the salt, nonce, ciphertext or tag is rejected every time.
- Wrong passphrase and tampered data give the same error. GCM can't tell them apart, and the tool shouldn't pretend it can.
- Reading and writing files as raw bytes, because encrypted data isn't text.
- Use `getpass` for passphrases so they don't show on screen or land in shell history. Keep test secrets in /tmp, outside the repo.

### Confusing / went wrong
- I tried to explain tamper detection by saying the length or salt changed, but the length never changed. The real reason is that the tag is recomputed and no longer matches.
- Wasn't sure what "CLI" meant at first: it's a thin layer over the same functions, so the tool can be run from the terminal.

### Next
- Build the CLI: argparse subcommands, hidden passphrase prompt, friendly errors, pyproject.toml so `cryptique` works as a command




## Day 4: CLI, installable command, banner (2 Dec 2026)

### Goal
Turn the cipher module (`kdf.py` + `cipher.py`) into a real command-line tool: `cryptique encrypt <file>` / `cryptique decrypt <file>`.

### What I built
- `cryptique/cli.py`: argparse with `encrypt` and `decrypt` subcommands, `-o/--output`, `--force`, and a global `--no-banner` flag.
- Hidden passphrase prompt with `getpass`. Encrypt asks twice, decrypt asks once.
- Overwrite protection: refuses to overwrite an existing output file unless `--force` is given. The check runs before the passphrase prompt.
- Clean Ctrl+C handling: `main()` wraps `run()` and exits with code 130 ("Cancelled.").
- `pyproject.toml` with a `[project.scripts]` entry point, installed with `pip install -e .`, so `cryptique` works from any folder while the venv is active.
- `cryptique/banner.py`: figlet "slant" ASCII banner, printed to stderr and only when stderr is a real terminal.
- `.gitignore` for `.venv/`, `*.egg-info/`, `__pycache__/`, `*.enc`, `*.dec` and throwaway test files.

### Concepts learned
1. **The passphrase is never stored.** The `.enc` file holds salt + nonce + ciphertext + GCM tag. To decrypt, the program reads the salt, re-derives the key from the typed passphrase, and tries to decrypt. A forgotten passphrase means the data is gone, by design.
2. **`getpass`** only hides the typing and keeps it out of shell history. The passphrase still exists in memory briefly while scrypt runs.
3. **Wrong passphrase detection.** A wrong passphrase gives a wrong key, so the GCM tag check fails (`InvalidTag`). `cipher.py` re-raises this as `ValueError`, and the CLI catches that specific exception and prints a friendly message.
4. **Catch specific exceptions.** `except Exception` hides real bugs. Catching `ValueError` and `FileNotFoundError` separately keeps genuine errors visible.
5. **Encrypt confirms the passphrase, decrypt does not.** A typo during encryption would lock me out permanently. A typo during decryption is just a retry.
6. **Entry points and editable installs.** `[project.scripts]` maps the `cryptique` command to `cryptique.cli:main`. `-e` means edits to the source take effect without reinstalling.
7. **stderr vs stdout, and `isatty()`.** The banner goes to stderr and only shows in an interactive terminal, so piping or scripting the tool never gets art mixed into real output.
8. **`.gitignore` only affects untracked files.** Already-tracked files need `git rm --cached`.

### Problems hit and how I fixed them
| Problem | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'cryptique'` | Ran `python -m cryptique.cli` from inside the package folder | Run from the project root, the folder that contains `cryptique/` |
| "Encrypted -> test.txt.enc" printed but no file existed | The encrypt call was still a placeholder comment | Imported and called `encrypt_file` / `decrypt_file` |
| File encrypted twice, success printed twice | New `try` block was added on top of the old lines | Deleted the old duplicate lines |
| Traceback on Ctrl+C at the prompt | `KeyboardInterrupt` was not handled | Wrapped `run()` in `main()` with an `except KeyboardInterrupt` |
| `IndentationError` after adding the banner | Two lines indented 8 and 5 spaces instead of 4 | Fixed the indentation |
| Figlet art looked wrong inside `banner.py` | Editor altered whitespace when pasting | Wrote the figlet output into the file with a script, and used a raw string `r"""` |

### Test results
- Encrypt then decrypt round trip returned the original text.
- Wrong passphrase gave "Decryption failed: wrong passphrase or corrupted data." with no traceback.
- `pip install -e .` worked, and `cryptique` runs from any directory.

### Git
Commits made or planned today:
- Add CLI with encrypt/decrypt subcommands and installable entry point
- Add .gitignore
- Add startup banner with --no-banner flag

### Useful commands
```
python -m cryptique.cli encrypt test.txt      # run from project root
pip install -e .                              # editable install
cryptique --no-banner encrypt test.txt --force
cryptique decrypt test.txt.enc -o back.txt
figlet -f slant CRYPTIQUE
git rm --cached <file>                        # untrack without deleting
```

### Status
Cipher half of the toolkit is complete: passphrase to key to encrypted file, usable as a real command.

### Next
Stego half: how LSB embedding and extraction work, then the `stego` subcommand, then the combined `secure` pipeline.




## Day 5: LSB steganography and the hide/reveal pipeline (4 Dec 2026)

### Goal
Add the steganography half: hide data inside an image, get it back out, and connect it to the encryption from Days 2 to 4.

### What I built
- `cryptique/stego.py` with four functions:
  - `bytes_to_bits` and `bits_to_bytes`: convert between bytes and lists of 0/1 bits.
  - `embed(image_path, data, output_path)`: hides bytes in the least significant bits of an image's colour values.
  - `extract(image_path)`: reads the hidden bytes back out.
- Two new CLI subcommands in `cryptique/cli.py`:
  - `hide <image> <secret>`: encrypts the secret file, then embeds the encrypted bytes in a PNG.
  - `reveal <image> -o <output>`: extracts the bytes, then decrypts them back into the original file.
- Added `pillow` to `pyproject.toml` and `requirements.txt`.

### Concepts learned
1. **Encryption vs steganography.** Encryption hides what a message says. Steganography hides the fact that a message exists. Using both gives two layers.
2. **A byte is 8 switches.** Each position has a value (128, 64, 32, 16, 8, 4, 2, 1) and the number is the sum of the switches that are ON. The letter `H` (72) is `0 1 0 0 1 0 0 0`.
3. **LSB (least significant bit).** The last switch is worth 1, so flipping it changes a colour value by at most 1, which the eye cannot see. Hiding data means overwriting only that last switch.
4. **How embedding works.** `flat[i] & 0xFE` turns the last switch OFF, then `| bit` sets it to the secret bit. Extracting reads `flat[i] & 1`.
5. **Capacity.** Each pixel has 3 colour values and each holds 1 bit. Capacity in bits is width x height x 3. My 3840 x 2160 image holds 24,883,200 bits, about 3.1 MB.
6. **The length header.** The extractor cannot tell where the secret ends, so the first 4 bytes store the message length, like a label on the box.
7. **Lossless formats only.** JPEG is lossy: it approximates pixel values to shrink the file, which scrambles the exact last bits. PNG keeps every value exactly, so output is always saved as PNG.
8. **Encrypt first, then embed.** Ciphertext looks like random noise, so the changed bits blend in, and anyone who does find the data still cannot read it.
9. **A value only changes if its last switch disagrees with the secret bit.** That is why only some of the first pixels changed in my test.

### Problems hit and how I fixed them
| Problem | Cause | Fix |
|---|---|---|
| Bit-shift lines (`>>`, `<<`) were confusing | Abstract notation | Learned them as "reading and adding the switch row" and treated the shifts as the computer's shortcut |
| `pyproject.toml` had a second `dependencies` block at the bottom | New block was added instead of editing the existing list | Added `"pillow"` inside the `[project]` dependencies list and deleted the stray block, then re-ran `pip install -e .` |
| Test script used the wrong image name | Example used `photo.png`, my file is `Arcane.png` | Matched the filename exactly (Linux is case-sensitive) |

### Test results
- `bytes_to_bits(b"Hi")` gave the 16 expected bits and `bits_to_bytes` rebuilt `b'Hi'`.
- `embed` on `Arcane.png` changed pixel values by at most 1, for example `(15, 30, 37)` became `(14, 30, 36)`.
- `extract` on the embedded image returned `b'Hello'`.
- Full pipeline: `hide` then `reveal` returned the original secret text.
- reveal with a wrong passphrase and reveal on an image with no hidden data both print a friendly error with no traceback.

### Useful commands
```
cryptique hide Arcane.png secret.txt -o Arcane_hidden.png
cryptique reveal Arcane_hidden.png -o secret_back.txt
```

### Limits worth remembering
- LSB hiding is simple and can be detected by analysis tools. The real protection comes from the encryption underneath, not from the hiding.
- The output must be PNG. Re-saving, resizing or converting the image to JPEG destroys the hidden data.
- A secret can only be as large as the image's capacity, minus the header and the encryption overhead.

### Next
- Error tests: wrong passphrase on `reveal`, and `reveal` on an image with nothing hidden.
- Unit tests for the cipher and stego modules.
- Ideas: a `capacity` command, and spreading bits across the image in a passphrase-keyed order instead of straight from the top-left.




## Day 6: Automated tests with pytest (4 Dec 2026)

### Goal
Lock down everything built so far with automated tests, so future changes (like the interactive mode) cannot silently break the cipher or the steganography.

### What I built
- `tests/test_stego.py` (11 tests): bit helpers, `embed` and `extract`.
- `tests/test_cipher.py` (11 tests): `encrypt`, `decrypt`, `encrypt_file`, `decrypt_file`.
- `tests/test_pipeline.py` (3 tests): the full hide and reveal path, with no CLI involved.
- Added `pytest` as a development-only dependency under `[project.optional-dependencies]` in `pyproject.toml`.
- Result: **25 tests, all passing, in under 4 seconds.**

### Concepts learned
1. **What a test is.** A small function that runs my code with a known input and checks the result. It replaces the manual commands I used to type to check things by hand.
2. **Naming.** Test files start with `test_` and so do test functions. That is how `pytest` finds them.
3. **`assert`.** Says "this must be true". If it is not, the test fails and `pytest` shows exactly which check broke.
4. **Round-trip tests.** Turn data into something else and back, and it must come out identical. Used for bits, hidden data and encryption.
5. **`tmp_path`.** A pytest feature that gives each test its own temporary folder and deletes it afterwards, so no test files pile up in the project.
6. **`pytest.raises(ValueError)`.** Passes only if that error actually happens. It proves the safety checks work: wrong passphrase, tampered data, too-short data, secret too big for the image.
7. **Building test data on the spot.** The tests create tiny images with Pillow instead of depending on `Arcane.png`, so they run anywhere.
8. **Testing the security claims.** The cipher tests prove the promises made in the README: a wrong passphrase fails, a single flipped bit is detected, the plaintext never appears in the output, and the same input encrypts differently every time because of the fresh salt and nonce.
9. **A test can reveal a bug.** `test_wrong_passphrase_leaves_no_output_file` could have failed if `decrypt_file` created the output before decrypting. It passed, so that is now proven instead of assumed.

### A limit of the design, found while writing tests
`extract` cannot always tell "no hidden data" from "an empty message". A solid-colour image with all-even values has zeros in every last bit, so it reads as a hidden message of length 0. In the real pipeline the encryption layer catches this afterwards, because the extracted bytes fail authentication. An all-white image is used in the test because its last bits are all ones, which gives a length too large to fit and triggers the error.

### Test coverage
| File | Tests | What it checks |
|---|---|---|
| `test_stego.py` | 11 | Bit conversion, embed/extract round trips (text, empty, all 256 byte values), pixels change by at most 1, original image untouched, oversize data rejected |
| `test_cipher.py` | 11 | Round trips, wrong passphrase, tampering, short data, plaintext not visible, unique output each time, file helpers, no partial output file |
| `test_pipeline.py` | 3 | Hide and reveal round trip, wrong passphrase on reveal, secret too big for the image |

### Useful commands
```
pip install -e ".[dev]"      # install the project plus pytest
python -m pytest -v          # run every test, one line each
python -m pytest -x          # stop at the first failure
python -m pytest tests/test_cipher.py   # run one file
```

### Git
- Add pytest suite for cipher, stego and hide/reveal pipeline
- `.pytest_cache/` belongs in `.gitignore`

### Status
Core is complete and tested: encryption, steganography, the CLI commands and the hide/reveal pipeline. The CLI layer itself (argument parsing, prompts) is covered by manual tests, not automated ones.

### Next
Day 7: Metasploit-style interactive mode. Running `cryptique` with no subcommand clears the screen, shows the banner, and opens a menu. The existing commands keep working for scripting. The tests will show right away if reshaping `cli.py` breaks anything.


## Day 7: Interactive menu mode (5 Dec 2026)

### Goal
Make Cryptique work like a real terminal application: type `cryptique`, the app opens in its own screen with the banner on top, and I choose actions from a menu instead of typing full commands. The existing commands must keep working for scripting.

### What I built
- `cryptique/interactive.py`: the menu loop, with prompts for file names, default output names, and a y/N question before overwriting.
- `cryptique/actions.py`: one shared copy of the encrypt, decrypt, hide and reveal logic, used by both the command line and the menu.
- `cryptique/cli.py`: now a thin layer. With no subcommand it opens the menu, otherwise it calls the matching action.
- `cryptique/banner.py`: added "Created by Ghosty" under the tagline.

### Concepts learned
1. **Raise errors instead of exiting.** The old code called `sys.exit(...)` on every problem, which is right for a command but would close the whole app on the first typo inside a menu. `actions.py` raises a custom `CryptiqueError` instead. The command line catches it and exits with the message, and the menu catches it, prints the message and returns to the menu.
2. **One copy of the logic, two front ends.** Moving the real work into `actions.py` means the command line and the menu cannot drift apart, and a fix in one place fixes both.
3. **Subcommand optional.** Removing `required=True` from `add_subparsers` lets `cryptique` run with no command, which is the signal to open the menu.
4. **`isatty()` check.** A menu needs a real person at a real terminal. If input or output is piped or scripted, the program exits with a hint to use a subcommand.
5. **ANSI escape codes.** `\033[2J` clears the screen and `\033[H` moves the cursor to the top-left. They are special text the terminal interprets instead of displaying.
6. **Output buffering.** Python holds `print(..., end="")` output back until a newline or a flush. My clear command waited in the buffer while the banner (sent to stderr, which is not held back) appeared first, so the clear fired afterwards and wiped the banner. The fix is `flush=True`, which forces the text out immediately and fixes the order.
7. **The alternate screen.** Programs like `htop`, `nano`, `vim` and `less` switch the terminal to a second screen with `\033[?1049h` and back with `\033[?1049l`. Inside it there is no scrollback, and leaving restores the previous terminal exactly. Metasploit only clears the screen. The separate-terminal feel comes from the alternate screen.
8. **Always restore the terminal.** Switching back is in a `finally` block, so Ctrl+C or an unexpected error cannot leave the terminal stuck on the alternate screen. If it ever does get stuck, typing `reset` fixes it.
9. **Details that make it feel polished.** Enter accepts a suggested default, dragged-and-dropped paths have their quotes stripped, and Ctrl+C during an action cancels just that action.

### Problems hit and how I fixed them
| Problem | Cause | Fix |
|---|---|---|
| Banner hidden when the menu opened | Clear command sat in the stdout buffer and fired after the banner printed to stderr | `flush=True` on the clear command |
| Earlier screens visible when scrolling up | Clearing the screen is not the same as a separate screen | Switched to the alternate screen, restored in `finally` |
| `sys.exit` inside shared logic would close the menu | Errors ended the whole program | Custom `CryptiqueError` raised by `actions.py` and handled by each front end |

### Test results
- `python -m pytest`: all 25 tests still pass after the refactor.
- Menu: encrypt, decrypt, hide and reveal all work; a missing file or wrong passphrase shows an error and returns to the menu.
- Command line: `cryptique encrypt ...`, `cryptique reveal ...` and `--no-banner` behave as before.

### Git
- Move encrypt/decrypt/hide/reveal logic into shared actions module
- Add interactive menu mode with alternate screen and author credit

### Status
Feature-complete for the original plan: passphrase encryption, LSB steganography, a tested core, an installable command and a full-screen interactive mode.

### Next
- Automated tests for the CLI and interactive layers.
- Optional polish: arrow-key menus (`questionary`) or coloured panels (`rich`).
- Final README screenshot or demo, then the `CODE_WALKTHROUGH.md` file with every module's code and an explanation.


## Day 8: Finishing touches, optional features and the v0.2.0 release (5 Dec 2026)

### Goal
Turn a working project into a finished, professional repository: license, wider tests, automatic testing on GitHub, and the useful optional features, then release version 0.2.0.

### What I built
- **MIT license** (`LICENSE`).
- **More tests**: `tests/test_actions.py` and `tests/test_cli.py` for the shared logic, argument parsing and the no-terminal guard. The suite grew from 25 to **48 tests**.
- **`capacity` command** (command line and menu option 5): shows how much an image can hold and the largest secret that will actually fit.
- **GitHub Actions** (`.github/workflows/tests.yml`): runs the tests on Python 3.10, 3.12 and 3.14 on every push, with a "passing" badge in the README.
- **Passphrase strength warning**: when creating a new passphrase, weak ones get a warning and a `[y/N]` question.
- **Menu polish with `rich`**: boxed menu, coloured results, and a progress spinner during slow work. New file `cryptique/ui.py`.
- **A bug fix**: `extract` on an image too small to hold the length label now gives a clean error instead of crashing.
- **Docs**: `CODE_WALKTHROUGH.md` with every module's code and explanation, a README update, and a GitHub About description with topics.

### Concepts learned
1. **Capacity and overhead.** An image holds `width x height x 3` bits. Encryption adds 44 bytes (16 salt + 12 nonce + 16 tag) and the length label adds 4, so the largest secret is smaller than the raw capacity. A test proves the reported number is exactly what `hide` accepts, and one byte more is rejected.
2. **Rounding hides small numbers.** 44 bytes vanishes when 3,110,396 is shown as "3.0 MB", so large sizes also print the exact byte count.
3. **`monkeypatch`.** A pytest tool that swaps something out for one test and restores it afterwards. It lets tests "type" a passphrase by replacing `getpass`.
4. **Continuous integration.** GitHub runs the tests on its own machines for every push. A **matrix** repeats the job for several Python versions. The green **badge** shows the current status.
5. **Dependencies must be declared.** CI installs only what `pyproject.toml` lists. A library that works on my machine but is missing from the file would fail on GitHub.
6. **Warn, don't block.** The strength check is advice, not a rule. It only runs when a passphrase is *created*, and it is a sanity check, not a real strength meter.
7. **Passing a function in (the `busy` hook).** The actions accept an optional `busy` function that wraps only the slow part of the work. The logic never imports `rich`, so it stays independent of how things are displayed. `nullcontext()` is the "do nothing" default.
8. **Context managers.** Anything used in a `with` block that sets something up and cleans it up afterwards. The spinner is one.
9. **Markup escaping.** `rich` reads square brackets as styling, so user text (file names, error messages) goes through `escape()` before printing.
10. **Output channels.** Normal results go to stdout, while the banner and spinner go to stderr. Scripts that capture the output never receive decoration.
11. **Releases.** A version number in `pyproject.toml`, a matching Git tag such as `v0.2.0`, and a GitHub release with notes mark a finished milestone.

### Problems hit and how I fixed them
| Problem | Cause | Fix |
|---|---|---|
| `ImportError: cannot import name 'umage_capacity'` | Typo in a test's import line | Corrected to `image_capacity` |
| `SyntaxError` on an import block in `test_actions.py` | Missing comma after a name when adding `capacity_action` | Added the comma |
| `ModuleNotFoundError: No module named 'rich'` | `rich` was added to `pyproject.toml` but not yet installed in the venv | Ran `pip install -e .` |
| Badge showed a broken image icon | Hand-written badge address did not match the repo | Copied the generated badge from the Actions tab |
| Capacity showed the same size for raw and usable | The 44-byte difference disappears when rounded to MB | Show the exact bytes for sizes of 1 KB and above |
| `extract` could crash on a tiny image | Image had fewer values than the length label needs | Added a size check, plus a test |

### Decisions
- **Skipped** the "delete the original after hiding" feature. Deleting a file is not a secure wipe on modern disks, so it would give a false sense of safety, and a bug could destroy someone's only copy.
- **Postponed** the passphrase-keyed pixel order (scattering the hidden bits across the image). It needs a change to `stego.py` that makes older hidden images unreadable, so it deserves its own release.
- **Kept** numbered menu choices instead of arrow-key menus, which come from a library that takes over the terminal and could clash with the separate-screen handling.

### Test results
- 48 tests pass locally in about 7 seconds.
- The GitHub Actions run is green on all three Python versions.
- Menu: boxed layout and colours show correctly, spinner appears during slow work, and quitting restores the terminal.

### Git
- Add MIT license and tests for actions and CLI
- Handle images too small to hold a length header in extract
- Add code walkthrough
- Add capacity command and menu option
- Add GitHub Actions workflow to run tests
- Warn about weak passphrases when creating a new one
- Add rich menu styling and progress spinner
- Bump version to 0.2.0 and update docs

### Status
Version 0.2.0 is feature-complete for its scope: passphrase encryption, LSB steganography with a capacity check, a full-screen styled menu, 48 automated tests, continuous integration, and complete documentation.

### Next (future work)
- Passphrase-keyed pixel order, so hidden bits are scattered instead of filling the image from the start.
- Optional arrow-key menu.
- A real strength meter such as `zxcvbn`.
- Tests that drive the interactive menu loop.



