"""Instalação do Client pelo pacote: ``install.json`` ao lado da venv e a ordem de busca do
Mutagen, do OpenSSH e do Git."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.transport_config import transport_config
from tsm_client import install
from tsm_client.adapters import git as git_adapter
from tsm_client.adapters.mutagen import pins
from tsm_client.adapters.sshkeygen import default_ssh_path
from tsm_client.config import ConfigError
from tsm_client.service import resolve_executable


def _git_root(base: Path) -> Path:
    root = base / "Git"
    for rel in ("cmd/git.exe", "usr/bin/ssh.exe", "usr/bin/ssh-keygen.exe"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(b"exe")
    return root


def _installed(tmp_path: Path, monkeypatch) -> install.Installation:
    root = tmp_path / "Programs" / "tsm"
    (root / "venv").mkdir(parents=True)
    exe = pins.executable_path(root)
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"mutagen")
    inst = install.record(root, python=Path(sys.executable), python_version="3.13.17",
                          git_root=_git_root(tmp_path), version="0.1.0", commit="abc1234",
                          now=datetime(2026, 11, 30, 12, 0, tzinfo=UTC))
    monkeypatch.setattr(sys, "prefix", str(root / "venv"))
    return inst


def test_record_writes_the_file_and_current_reads_it(tmp_path, monkeypatch):
    inst = _installed(tmp_path, monkeypatch)
    data = json.loads(inst.path.read_text("utf-8"))
    assert data["format"] == 1
    assert data["package"] == {"version": "0.1.0", "commit": "abc1234"}
    assert data["installed_at"] == "2026-11-30T12:00:00Z"
    assert data["mutagen"]["version"] == pins.MUTAGEN_VERSION
    assert install.current() == inst
    assert inst.ssh_dir == tmp_path / "Git" / "usr" / "bin"
    assert inst.git == tmp_path / "Git" / "cmd" / "git.exe"
    assert not (inst.root / "install.json.tmp").exists()


def test_without_install_json_nothing_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "venv"))
    assert install.current() is None


@pytest.mark.parametrize("missing", ["cmd/git.exe", "usr/bin/ssh.exe", "usr/bin/ssh-keygen.exe"])
def test_record_refuses_an_incomplete_git(tmp_path, missing):
    root = tmp_path / "tsm"
    exe = pins.executable_path(root)
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"m")
    git_root = _git_root(tmp_path)
    (git_root / missing).unlink()
    with pytest.raises(install.InstallError, match="Git for Windows incompleto"):
        install.record(root, python=Path(sys.executable), python_version="3.13.1",
                       git_root=git_root, version="0.1.0", commit="c")
    assert not (root / "install.json").exists()


def test_record_refuses_without_mutagen_and_relative_paths(tmp_path):
    root = tmp_path / "tsm"
    root.mkdir()
    with pytest.raises(install.InstallError, match="Mutagen ausente"):
        install.record(root, python=Path(sys.executable), python_version="3.13.1",
                       git_root=_git_root(tmp_path), version="0.1.0", commit="c")
    with pytest.raises(install.InstallError, match="caminho absoluto"):
        install.record(Path("rel"), python=Path(sys.executable), python_version="3.13.1",
                       git_root=_git_root(tmp_path), version="0.1.0", commit="c")


@pytest.mark.parametrize(("mutate", "message"), [
    (lambda d: d.update(format=2), "format 2"),
    (lambda d: d.update(format=True), "format True"),
    (lambda d: d.pop("git"), "campo ausente: git"),
    (lambda d: d.update(extra=1), "campo desconhecido: extra"),
    (lambda d: d["git"].update(ssh_dir="usr/bin"), "git.ssh_dir: caminho absoluto"),
    (lambda d: d["package"].update(version=""), "package.version: esperado texto"),
    (lambda d: d.update(mutagen=[]), "mutagen: esperado um objeto"),
])
def test_invalid_install_json_is_refused(tmp_path, monkeypatch, mutate, message):
    inst = _installed(tmp_path, monkeypatch)
    data = json.loads(inst.path.read_text("utf-8"))
    mutate(data)
    inst.path.write_text(json.dumps(data), "utf-8")
    with pytest.raises(install.InstallError, match=message):
        install.current()


def test_unreadable_json_and_bom(tmp_path, monkeypatch):
    inst = _installed(tmp_path, monkeypatch)
    raw = inst.path.read_text("utf-8")
    inst.path.write_bytes(b"\xef\xbb\xbf" + raw.encode())  # gravado com BOM: aceito
    assert install.current() == inst
    inst.path.write_text("{", "utf-8")
    with pytest.raises(install.InstallError, match="JSON inválido"):
        install.current()


def _cfg(tmp_path: Path, executable: Path | None = None):
    return transport_config(tmp_path, device_id="pc", data_directory="mutagen-data",
                            bindings=[], executable=executable)


def test_resolution_order_for_mutagen(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, tmp_path / "cfg-mutagen.exe")
    assert resolve_executable(cfg) == tmp_path / "cfg-mutagen.exe"  # a config vence
    inst = _installed(tmp_path, monkeypatch)
    cfg = _cfg(tmp_path)
    assert resolve_executable(cfg, cwd=tmp_path) == inst.mutagen
    inst.path.write_text("[]", "utf-8")
    with pytest.raises(ConfigError, match=r"install\.json"):
        resolve_executable(cfg, cwd=tmp_path)


def test_resolution_order_for_openssh(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "nada" / "venv"))
    assert default_ssh_path("win32") == Path(r"C:\Program Files\Git\usr\bin")
    assert default_ssh_path("linux") == Path("/usr/bin")
    inst = _installed(tmp_path, monkeypatch)
    assert default_ssh_path("win32") == inst.ssh_dir


def test_resolution_order_for_git(tmp_path, monkeypatch):
    inst = _installed(tmp_path, monkeypatch)
    assert git_adapter.find_git("C:/outro/git.exe") == "C:/outro/git.exe"
    monkeypatch.setattr(git_adapter.shutil, "which", lambda name: "C:/path/git.exe")
    assert git_adapter.find_git(None) == str(inst.git)
    inst.path.unlink()
    assert git_adapter.find_git(None) == "C:/path/git.exe"


@pytest.mark.parametrize(("version", "note", "ok"), [
    ((3, 12, 9), "abaixo de 3.13", False),
    ((3, 13, 0), "", True),
    ((3, 13, 17), "", True),
    ((3, 14, 1), "versão não testada", True),
    ((3, 15, 0), "versão não testada", True),
])
def test_python_note(version, note, ok):
    assert install.python_note(version) == (note, ok)


def test_record_command_line(tmp_path, capsys):
    root = tmp_path / "tsm"
    exe = pins.executable_path(root)
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"m")
    argv = ["record", "--root", str(root), "--python", sys.executable,
            "--python-version", "3.13.17", "--git-root", str(_git_root(tmp_path)),
            "--version", "0.1.0", "--commit", "abc"]
    assert install.main(argv) == 0
    assert "instalação registrada" in capsys.readouterr().out
    assert install.load(root).commit == "abc"
    (root / "mutagen").rename(tmp_path / "fora")
    assert install.main(argv) == 2
    assert "Mutagen ausente" in capsys.readouterr().err
