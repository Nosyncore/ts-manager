"""Linhas locais do ``tsm doctor`` (Python, instalação, ``ssh-keygen``, ``git``, ACL da
chave) e o ``doctor`` antes do cadastro e com ``--local``."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from tsm_client import install, local_check
from tsm_client.adapters.acl import AclError, WindowsAcl, parse_dacl
from tsm_client.adapters.git import GitUnavailable
from tsm_client.cli import EXIT_CONFIG, EXIT_MUTAGEN, EXIT_OK, run
from tsm_client.enroll import Toolkit
from tsm_client.service import DoctorReport

USER = "S-1-5-21-1-2-3-1001"


def test_python_line():
    assert local_check.python_line((3, 13, 17), "C:/py.exe") == (
        "python", "3.13.17 (C:/py.exe)", True)
    assert local_check.python_line((3, 14, 0), "C:/py.exe") == (
        "python", "3.14.0 (C:/py.exe): versão não testada", True)
    assert local_check.python_line((3, 12, 1), "C:/py.exe")[2] is False


def test_install_line(tmp_path):
    assert local_check.install_line(lambda: None)[2] is True

    def broken():
        raise install.InstallError("install.json: JSON inválido")

    assert local_check.install_line(broken) == ("instalação", "install.json: JSON inválido",
                                                False)
    inst = install.Installation(tmp_path, "0.1.0", "abc", Path("C:/py"), "3.13.1",
                                Path("C:/G"), Path("C:/G/cmd/git.exe"), Path("C:/G/usr/bin"),
                                "0.18.1", Path("C:/m.exe"), "2026-11-30T12:00:00Z")
    label, value, ok = local_check.install_line(lambda: inst)
    assert ok and "0.1.0, commit abc" in value and str(tmp_path) in value


@pytest.mark.parametrize(("text", "expected"), [
    ("OpenSSH_10.2p1, OpenSSL 3.5.5 27 Jan 2026", (10, 2)),
    ("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2", (9, 5)),
    ("OpenSSH_8.0p1", (8, 0)),
    ("não executável", None),
])
def test_openssh_version(text, expected):
    assert local_check.openssh_version(text) == expected


def _ssh_dir(tmp_path, keygen=True):
    d = tmp_path / "usr" / "bin"
    d.mkdir(parents=True)
    (d / "ssh.exe").write_bytes(b"x")
    if keygen:
        (d / "ssh-keygen.exe").write_bytes(b"x")
    return d


def test_keygen_line(tmp_path):
    d = _ssh_dir(tmp_path)
    calls = []

    def version(exe, flag):
        calls.append((exe, flag))
        return "OpenSSH_10.2p1, OpenSSL 3.5.5"

    label, value, ok = local_check.keygen_line(d, version)
    assert ok and label == "ssh-keygen" and "ssh-keygen.exe" in value
    assert calls == [(d / "ssh.exe", "-V")]
    assert local_check.keygen_line(d, lambda e, f: "OpenSSH_8.0p1")[2] is False
    assert "8.1 ou mais novo" in local_check.keygen_line(d, lambda e, f: "OpenSSH_8.0p1")[1]
    assert local_check.keygen_line(d, lambda e, f: "não executável")[2] is False


def test_keygen_line_missing(tmp_path):
    d = _ssh_dir(tmp_path, keygen=False)
    label, value, ok = local_check.keygen_line(d, lambda e, f: pytest.fail("não executa"))
    assert not ok and value.startswith("ausente:")


def test_git_line():
    line = local_check.git_line(None, lambda e, f: "git version 2.53.0.windows.2",
                                lambda configured: "C:/Git/cmd/git.exe")
    assert line == ("git", "C:/Git/cmd/git.exe (git version 2.53.0.windows.2)", True)
    assert local_check.git_line(None, lambda e, f: "não executável",
                                lambda c: "C:/x/git.exe")[2] is False

    def missing(configured):
        raise GitUnavailable("git não encontrado")

    assert local_check.git_line(None, finder=missing) == ("git", "git não encontrado", False)


@pytest.mark.parametrize(("sddl", "expected"), [
    (f"D:P(A;;FA;;;{USER})", (True, [USER])),
    (f"D:AI(A;ID;FA;;;{USER})(A;ID;FA;;;SY)(A;ID;FA;;;BA)", (False, [USER, "SY", "BA"])),
    (f"D:P(A;;FA;;;{USER})(D;;FA;;;WD)", (True, [USER])),
    (f"O:BAD:P(A;;FA;;;{USER})(A;;FR;;;BU)S:NO_ACCESS_CONTROL", (True, [USER, "BU"])),
    ("O:BA", (False, [])),
])
def test_parse_dacl(sddl, expected):
    assert parse_dacl(sddl) == expected


def _key(tmp_path):
    key = tmp_path / "id_ed25519"
    key.write_bytes(b"chave")
    return key


def test_key_acl_only_the_user(tmp_path):
    key = _key(tmp_path)
    line = local_check.key_acl_line(key, platform="win32", sddl=lambda p: f"D:P(A;;FA;;;{USER})",
                                    user_sid=lambda: USER)
    assert line == ("chave do dispositivo", f"{key} (acesso só do usuário)", True)


@pytest.mark.parametrize(("sddl", "fragments"), [
    (f"D:AI(A;ID;FA;;;{USER})", ["herda permissões da pasta"]),
    (f"D:P(A;;FA;;;{USER})(A;;FR;;;WD)", ["outros com acesso: WD"]),
    ("D:P(A;;FA;;;S-1-5-21-9)", ["sem entrada do usuário", "outros com acesso: S-1-5-21-9"]),
])
def test_key_acl_refusals(tmp_path, sddl, fragments):
    key = _key(tmp_path)
    label, value, ok = local_check.key_acl_line(key, platform="win32", sddl=lambda p: sddl,
                                                user_sid=lambda: USER)
    assert not ok
    for fragment in fragments:
        assert fragment in value
    assert "não confere a permissão da chave" in value
    assert f'icacls "{key}" /inheritance:r /grant:r *{USER}:F' in value


def test_key_acl_errors_and_posix(tmp_path):
    assert local_check.key_acl_line(tmp_path / "nada")[1].startswith("ausente:")

    def fail(path):
        raise AclError("não foi possível ler a ACL")

    key = _key(tmp_path)
    assert local_check.key_acl_line(key, platform="win32", sddl=fail, user_sid=lambda: USER)[2] \
        is False
    assert local_check.key_acl_line(key, platform="linux", mode=lambda p: 0o100600)[2] is True
    line = local_check.key_acl_line(key, platform="linux", mode=lambda p: 0o100644)
    assert not line[2] and "chmod 600" in line[1]


@pytest.mark.skipif(sys.platform != "win32", reason="ACL do Windows")
def test_key_acl_real_file(tmp_path):
    key = _key(tmp_path)
    assert local_check.key_acl_line(key)[2] is False  # herdada da pasta temporária
    WindowsAcl().restrict_file(key)  # o mesmo que o enroll aplica
    assert local_check.key_acl_line(key) == ("chave do dispositivo",
                                             f"{key} (acesso só do usuário)", True)


def test_local_lines_composition(tmp_path, monkeypatch):
    monkeypatch.setattr(local_check, "keygen_line", lambda d: ("ssh-keygen", str(d), True))
    monkeypatch.setattr(local_check, "git_line", lambda g: ("git", str(g), True))
    monkeypatch.setattr(local_check, "key_acl_line", lambda k: ("chave do dispositivo", "k", True))
    head, tail = local_check.local_lines(tmp_path, "C:/g.exe", None)
    assert [h[0] for h in head] == ["python", "instalação"]
    assert tail == [("ssh-keygen", str(tmp_path), True), ("git", "C:/g.exe", True)]
    _, tail = local_check.local_lines(tmp_path, None, tmp_path / "k")
    assert tail[-1][0] == "chave do dispositivo"


def _home_line(tmp_path, workspace):
    from tests.transport_config import BindingSpec, transport_config
    from tsm_client.adapters.mutagen import MutagenAdapter
    from tsm_client.service import TransportService

    from .fakes import FakeRunner, ok

    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg = transport_config(tmp_path, device_id="pc", data_directory="dados",
                           ssh_home="home-ssh", executable=tmp_path / "m.exe",
                           bindings=[BindingSpec("demo-pc", "work", "cache", workspace,
                                                 "tsm-demo-pc:/srv/ts/projects/demo/shared")
                                     ] if workspace else [])
    (tmp_path / "m.exe").write_bytes(b"x")
    runner = FakeRunner()
    runner.on("version", respond=ok("0.18.1\n"))
    svc = TransportService(cfg, MutagenAdapter(tmp_path / "m.exe", runner))
    return next(line for line in svc.doctor().lines if line[0] == "HOME gerenciado")


def test_managed_ssh_home_only_required_with_an_ssh_binding(tmp_path):
    label, value, ok = _home_line(tmp_path, None)
    assert ok and value.endswith("(sem vínculo SSH)")
    label, value, ok = _home_line(tmp_path / "b", "tsm-demo-pc:/srv/ts/projects/demo/ws/tree")
    assert not ok


class Svc:
    def __init__(self, ok=True):
        self.ok = ok

    def doctor(self) -> DoctorReport:
        r = DoctorReport()
        r.add("mutagen", "C:/m.exe", ok=self.ok)
        return r


def _doctor(home: Path, *args, ok=True, local=None):
    seen = []

    def check(ssh_dir, git, key):
        seen.append((ssh_dir, git, key))
        return [("python", "3.13", True)], [("git", "g", True)]

    toolkit = Toolkit(local_check=local or check)
    out, err = io.StringIO(), io.StringIO()
    code = run(["--home", str(home), "doctor", *args], toolkit=toolkit,
               service_factory=lambda cfg: Svc(ok), environ={}, out=out, err=err)
    return code, out.getvalue(), seen


def test_doctor_before_enroll_shows_only_local_lines(tmp_path):
    home = tmp_path / "home"
    code, out, seen = _doctor(home)
    assert code == EXIT_OK, out
    assert out.splitlines() == [
        "ok  python: 3.13", "ok  mutagen: C:/m.exe", "ok  git: g",
        "ok  dispositivo: não cadastrado neste diretório do tsm: rode "
        "'tsm enroll --manager <URL> --invite <código>'"]
    assert seen[0][2] is None  # sem chave a conferir
    assert not home.exists()  # nada criado antes do enroll
    code, out, _ = _doctor(home, ok=False)
    assert code == EXIT_MUTAGEN


def test_doctor_local_skips_the_manager(tmp_path, monkeypatch):
    from tests.unit.test_cli_identity import Cli

    cli = Cli(tmp_path)
    cli.enroll()
    monkeypatch.setattr("tsm_client.cli._manager_report",
                        lambda home, toolkit: pytest.fail("--local não consulta o Manager"))
    code, out, seen = _doctor(cli.home, "--local")
    assert code == EXIT_OK, out
    assert "dispositivo" not in out
    assert seen[0][2] == cli.home / "ssh" / ".ssh" / "id_ed25519"


def test_doctor_with_device_includes_the_manager(tmp_path, monkeypatch):
    from tests.unit.test_cli_identity import Cli

    cli = Cli(tmp_path)
    cli.enroll()
    monkeypatch.setattr("tsm_client.cli._manager_report",
                        lambda home, toolkit: [("manager", "http://x", True)])
    code, out, _ = _doctor(cli.home)
    assert code == EXIT_OK and out.splitlines()[-1] == "ok  manager: http://x"


def test_doctor_with_a_broken_install_json(tmp_path, monkeypatch):
    root = tmp_path / "inst"
    (root / "venv").mkdir(parents=True)
    (root / "install.json").write_text("{", "utf-8")
    monkeypatch.setattr(sys, "prefix", str(root / "venv"))
    code, out, _ = _doctor(tmp_path / "home", local=local_check.local_lines)
    assert code == EXIT_CONFIG  # o diretório do OpenSSH vem do install.json inválido
