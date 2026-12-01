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

CYAN = "\033[96m"
DIM = "\033[2m"
RESET = "\033[0m"


def show_banner():
    # Only show in an interactive terminal, and keep stdout clean
    if not sys.stderr.isatty():
        return
    print(f"{CYAN}{BANNER}{RESET}{DIM}{TAGLINE}{RESET}\n", file=sys.stderr)
