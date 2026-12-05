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


def test_menu_refuses_to_run_without_a_terminal():
    # under pytest there is no real terminal, so the menu must refuse to open
    with pytest.raises(SystemExit):
        start()


def test_cli_capacity_prints_sizes(tmp_path, monkeypatch, capsys):
    img = tmp_path / "cover.png"
    Image.new("RGB", (20, 20), (1, 2, 3)).save(img, format="PNG")

    run_cli(monkeypatch, "capacity", str(img))

    assert "102 bytes" in capsys.readouterr().out
