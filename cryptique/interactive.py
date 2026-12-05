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
