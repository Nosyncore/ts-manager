"""Extração do agente Mutagen fixado (``scripts/fetch_mutagen.py``) com pacote sintético."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import tarfile

import pytest

from tests.conftest import REPO_ROOT
from tsm_client.adapters.mutagen import pins


def _load():
    spec = importlib.util.spec_from_file_location("fetch_mutagen_script",
                                                  REPO_ROOT / "scripts" / "fetch_mutagen.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load()
AGENT = b"\x7fELF agente de teste"


def _bundle(path, members):
    with tarfile.open(path, "w:gz") as tf:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            elif kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tf.addfile(info)
            else:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
    return path


@pytest.fixture
def pinned(monkeypatch):
    monkeypatch.setattr(pins, "AGENT_SHA256", {"linux_arm64": hashlib.sha256(AGENT).hexdigest(),
                                               "linux_amd64": "0" * 64})


def test_pins_cover_the_server_agents():
    assert set(pins.AGENT_SHA256) == set(pins.REQUIRED_AGENTS)
    assert all(len(h) == 64 and int(h, 16) >= 0 for h in pins.AGENT_SHA256.values())


def test_extracts_only_the_pinned_member(tmp_path, pinned):
    bundle = _bundle(tmp_path / "a.tar.gz", [("linux_amd64", "file", b"outro"),
                                             ("linux_arm64", "file", AGENT)])
    assert F.extract_agent(bundle, "linux_arm64") == AGENT


def test_write_agent_creates_the_file(tmp_path, pinned, capsys):
    bundle = _bundle(tmp_path / "a.tar.gz", [("linux_arm64", "file", AGENT)])
    out = tmp_path / "ctx" / "agent" / "mutagen-agent"
    F.write_agent(bundle, "linux_arm64", out)
    assert out.read_bytes() == AGENT
    assert "hash fixado confere" in capsys.readouterr().out


@pytest.mark.parametrize(("members", "platform_name", "message"), [
    ([("linux_amd64", "file", b"x")], "linux_amd64", "hash do agente não confere"),
    ([("linux_amd64", "file", b"x")], "linux_arm64", "pacote de agentes sem linux_arm64"),
    ([("linux_arm64", "link", b"")], "linux_arm64", "não é arquivo regular"),
    ([("linux_arm64", "dir", b"")], "linux_arm64", "não é arquivo regular"),
    ([("linux_arm64", "file", AGENT)], "windows_amd64", "agente sem hash fixado"),
])
def test_refusals(tmp_path, pinned, members, platform_name, message):
    bundle = _bundle(tmp_path / "a.tar.gz", members)
    with pytest.raises(SystemExit, match=message):
        F.extract_agent(bundle, platform_name)


def test_agent_options_go_together():
    with pytest.raises(SystemExit):
        F.main(["--agent", "linux_arm64"])


def test_installed_tools_write_the_agent_without_download(tmp_path, pinned, monkeypatch):
    platform_name = "windows_amd64"
    dest = pins.install_dir(tmp_path, platform_name)
    dest.mkdir(parents=True)
    (dest / pins.ASSETS[platform_name].executable).write_bytes(b"exe")
    _bundle(dest / pins.AGENT_BUNDLE_NAME, [("linux_arm64", "file", AGENT)])
    monkeypatch.setattr(F, "_download", lambda url: pytest.fail("download inesperado"))
    out = tmp_path / "agent"
    assert F.main(["--tools-dir", str(tmp_path), "--platform", platform_name,
                   "--agent", "linux_arm64", "--agent-out", str(out)]) == 0
    assert out.read_bytes() == AGENT
