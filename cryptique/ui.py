from rich.console import Console

console = Console(highlight=False)                       # normal output
_status_console = Console(stderr=True)    # progress goes to stderr, keeping stdout clean


def busy(message):
    """Show an animated spinner with a message while slow work runs."""
    return _status_console.status(f"[cyan]{message}[/]", spinner="dots")
