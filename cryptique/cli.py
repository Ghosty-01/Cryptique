import argparse
import getpass
import os
import sys

from cryptique.banner import show_banner
from cryptique.cipher import encrypt_file, decrypt_file


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cryptique",
        description="Encrypt and decrypt files with a passphrase.",
    )
    parser.add_argument("--no-banner", action="store_true", help="Hide the startup banner")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="Encrypt a file")
    enc.add_argument("input", help="Path of the file to encrypt")
    enc.add_argument("-o", "--output", help="Where to write the result")
    enc.add_argument("--force", action="store_true", help="Overwrite existing output")

    dec = sub.add_parser("decrypt", help="Decrypt a file")
    dec.add_argument("input", help="Path of the file to decrypt")
    dec.add_argument("-o", "--output", help="Where to write the result")
    dec.add_argument("--force", action="store_true", help="Overwrite existing output")

    return parser


def prompt_passphrase(confirm=False):
    passphrase = getpass.getpass("Passphrase: ")
    if not passphrase:
        sys.exit("Error: passphrase cannot be empty.")
    if confirm:
        again = getpass.getpass("Confirm passphrase: ")
        if passphrase != again:
            sys.exit("Error: passphrases do not match.")
    return passphrase


def check_overwrite(path, force):
    if os.path.exists(path) and not force:
        sys.exit(f"Error: {path} already exists. Use --force to overwrite.")


def run():
    args = build_parser().parse_args()

    if not args.no_banner:
        show_banner()

    if args.command == "encrypt":
        output = args.output or args.input + ".enc"
        check_overwrite(output, args.force)
        passphrase = prompt_passphrase(confirm=True)
        try:
            encrypt_file(args.input, output, passphrase)
        except FileNotFoundError:
            sys.exit(f"Error: file not found: {args.input}")
        print(f"Encrypted -> {output}")

    elif args.command == "decrypt":
        output = args.output or args.input.removesuffix(".enc") + ".dec"
        check_overwrite(output, args.force)
        passphrase = prompt_passphrase()
        try:
            decrypt_file(args.input, output, passphrase)
        except ValueError as e:
            sys.exit(f"Error: {e}")
        except FileNotFoundError:
            sys.exit(f"Error: file not found: {args.input}")
        print(f"Decrypted -> {output}")


def main():
    try:
        run()
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
