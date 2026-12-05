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
