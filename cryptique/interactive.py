import os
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

ENTER_ALT_SCREEN = "\033[?1049h"
LEAVE_ALT_SCREEN = "\033[?1049l"

MENU = """
   1) Encrypt a file
   2) Decrypt a file
   3) Hide a file in an image
   4) Reveal a file from an image
   5) Check how much an image can hold
   6) Quit
"""


def clear_screen():
    print("\033[2J\033[H", end="", flush=True)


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
        print("\n   Cancelled.")
        return
    print()
    result = encrypt_action(src, out, force=True)
    print(f"\n   Encrypted -> {result}")


def do_decrypt():
    src = ask("File to decrypt")
    out = ask("Save as", src.removesuffix(".enc") + ".dec")
    if not confirm_overwrite(out):
        print("\n   Cancelled.")
        return
    print()
    result = decrypt_action(src, out, force=True)
    print(f"\n   Decrypted -> {result}")


def do_hide():
    image = ask("Cover image (PNG)")
    secret = ask("File to hide")
    out = ask("Save as", os.path.splitext(image)[0] + "_hidden.png")
    if not confirm_overwrite(out):
        print("\n   Cancelled.")
        return
    print()
    result = hide_action(image, secret, out, force=True)
    print(f"\n   Hidden -> {result}")


def do_reveal():
    image = ask("Image with hidden data")
    out = ask("Save revealed file as")
    if not confirm_overwrite(out):
        print("\n   Cancelled.")
        return
    print()
    result = reveal_action(image, out, force=True)
    print(f"\n   Revealed -> {result}")


def do_capacity():
    image = ask("Image to check")
    raw, usable = capacity_action(image)
    print(f"\n   Raw capacity:   {human_size(raw)}")
    print(f"   Largest secret: {human_size(usable)}  (after encryption overhead)")



ACTIONS = {"1": do_encrypt, "2": do_decrypt, "3": do_hide, "4": do_reveal, "5": do_capacity}

def run_action(action):
    print()
    try:
        action()
    except CryptiqueError as e:
        print(f"\n   Error: {e}")
    except KeyboardInterrupt:
        print("\n\n   Cancelled.")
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
            print(MENU)
            choice = input("   Choose an option: ").strip().lower()

            if choice in ("6", "q", "quit", "exit"):
                break
            elif choice in ACTIONS:
                run_action(ACTIONS[choice])
            else:
                print("\n   Invalid choice. Pick a number from 1 to 6.")
                pause()
    except EOFError:        # Ctrl+D
        pass
    finally:
        # Always switch back, even on Ctrl+C or an unexpected error
        sys.stdout.write(LEAVE_ALT_SCREEN)
        sys.stdout.flush()

    print("Goodbye.")
