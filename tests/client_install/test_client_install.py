"""Instalação do Client pelo pacote (``install.ps1``/``uninstall.ps1``) numa pasta temporária.

Pacote real (``scripts/build_client_bundle.py``), Windows PowerShell 5.1 com a marca da web nos
scripts (como um zip baixado), wheels sem rede (proxy apontando para uma porta fechada) e o
Mutagen de um espelho local dos arquivos originais da release, servido por HTTP em
``127.0.0.1`` e conferido pelos hashes fixados. O ``PATH`` real nunca é tocado
(``-NoPathUpdate``); ao fim, o valor bruto dele é conferido.
"""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT
from tests.identity.conftest import Pc
from tests.manager.conftest import DEMO
from tests.manager.server import Server
from tsm_client.adapters.mutagen import pins

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(sys.platform != "win32", reason="instalação no Windows"),
              pytest.mark.timeout(900)]

SPELLS = "data/scripts/spells.lua"
CLOSED_PROXY = "http://127.0.0.1:9"


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_client_bundle_script",
                                                  REPO_ROOT / "scripts" / "build_client_bundle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _user_path() -> tuple[str, str]:
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "$k = Get-Item 'HKCU:\\Environment'; "
                        "$k.GetValueKind('Path'); "
                        "$k.GetValue('Path', '', 'DoNotExpandEnvironmentNames')"],
                       capture_output=True, text=True, encoding="utf-8", check=True)
    kind, _, value = r.stdout.partition("\n")
    return kind.strip(), value.rstrip("\r\n")


class Mirror:
    """Servidor HTTP local com os arquivos da release; conta os pedidos e aceita trocas."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.requests: list[str] = []
        self.override: dict[str, bytes] = {}
        mirror = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - nome da API do http.server
                name = self.path.rsplit("/", 1)[-1]
                mirror.requests.append(name)
                data = mirror.override.get(name)
                if data is None and (mirror.root / name).is_file():
                    data = (mirror.root / name).read_bytes()
                if data is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/v{pins.MUTAGEN_VERSION}/"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class Bundle:
    def __init__(self, directory: Path, mirror: Mirror, base: Path) -> None:
        self.dir = directory
        self.mirror = mirror
        self.base = base

    def run(self, script: str, *args: str, home: Path | None = None,
            base_url: bool = True, script_dir: Path | None = None) -> tuple[int, str, str, float]:
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str((script_dir or self.dir) / script), *args]
        if script == "install.ps1" and base_url:
            argv += ["-MutagenBaseUrl", self.mirror.url]
        env = {**os.environ, "HTTP_PROXY": CLOSED_PROXY, "HTTPS_PROXY": CLOSED_PROXY,
               "NO_PROXY": "127.0.0.1,localhost", "PIP_NO_CACHE_DIR": "1"}
        env.pop("PYTHONIOENCODING", None)
        if home is not None:
            env["TSM_HOME"] = str(home)
        start = time.monotonic()
        r = subprocess.run(argv, capture_output=True, env=env, timeout=600, check=False)
        elapsed = time.monotonic() - start
        out = r.stdout.decode("utf-8", "replace")
        err = r.stderr.decode("utf-8", "replace")
        print(f"\n[{script} {' '.join(args)}] -> {r.returncode} em {elapsed:.1f} s\n{out}{err}")
        return r.returncode, out, err, elapsed


@pytest.fixture(scope="module")
def mirror() -> Iterator[Mirror]:
    root = pins.mirror_dir(REPO_ROOT / ".tools")
    if not (root / pins.ASSETS["windows_amd64"].archive).is_file():
        pytest.fail("espelho do Mutagen ausente: rode 'python scripts/fetch_mutagen.py --mirror'")
    m = Mirror(root)
    yield m
    m.close()


@pytest.fixture(scope="module")
def bundle(tmp_path_factory, mirror) -> Bundle:
    base = tmp_path_factory.mktemp("tsm-install")
    builder = _load_builder()
    target = builder.build(REPO_ROOT, base / "dist", allow_dirty=True, log=lambda m: None)
    with zipfile.ZipFile(target) as zf:
        zf.extractall(base / "bundle")
    directory = base / "bundle" / target.stem
    for name in ("install.ps1", "uninstall.ps1", "tsm-setup.ps1"):  # como um download
        with open(f"{directory / name}:Zone.Identifier", "w", encoding="ascii") as f:
            f.write("[ZoneTransfer]\nZoneId=3\n")
    return Bundle(directory, mirror, base)


@pytest.fixture(scope="module", autouse=True)
def real_path_untouched() -> Iterator[None]:
    before = _user_path()
    yield
    assert _user_path() == before, "o PATH real do usuário mudou"


def _processes_under(directory: Path) -> list[str]:
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and "
                        f"$_.ExecutablePath.StartsWith('{directory}\\', "
                        "[StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { "
                        "\"$($_.ProcessId) $($_.ExecutablePath)\" }"],
                       capture_output=True, text=True, encoding="utf-8", check=True)
    return [line for line in r.stdout.splitlines() if line.strip()]


@pytest.fixture(scope="module", autouse=True)
def nothing_left_running(bundle) -> Iterator[None]:
    yield
    assert _processes_under(bundle.base) == []


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _install(bundle: Bundle, name: str, **kw) -> tuple[Path, Path, tuple]:
    root = bundle.base / name
    root.mkdir(0o700)  # só do usuário (no Windows, o Python 3.13 aplica a ACL do dono)
    inst, home = root / "Programs" / "tsm", root / "home"
    result = bundle.run("install.ps1", "-InstallDir", str(inst), "-NoPathUpdate", home=home, **kw)
    return inst, home, result


def _tsm(inst: Path, home: Path, *args: str, ok: tuple[int, ...] = (0,)) -> str:
    r = subprocess.run([str(inst / "bin" / "tsm.exe"), "--home", str(home), *args],
                       capture_output=True, timeout=600, check=False,
                       env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    out, err = r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    assert r.returncode in ok, f"tsm {' '.join(args)} -> {r.returncode}\n{out}{err}"
    return out


def _start_daemon(inst: Path, home: Path) -> None:
    data = home / "mutagen-data"
    data.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "MUTAGEN_DATA_DIRECTORY": str(data), "MUTAGEN_DISABLE_AUTOSTART": "1"}
    subprocess.run([str(pins.executable_path(inst)), "daemon", "start"], env=env, check=True,
                   capture_output=True, timeout=60)


# ---------------------------------------------------------------- instalação e reinstalação


def test_fresh_install_and_reinstall(bundle):
    bundle.mirror.requests.clear()
    inst, home, (code, out, err, fresh) = _install(bundle, "fresh")
    assert code == 0, err
    exe = pins.executable_path(inst)
    expected = pins.ASSETS["windows_amd64"].extracted_sha256
    assert _sha(exe) == expected["mutagen.exe"]
    assert _sha(exe.parent / pins.AGENT_BUNDLE_NAME) == expected[pins.AGENT_BUNDLE_NAME]
    assert bundle.mirror.requests == [pins.SHA256SUMS_NAME, pins.ASSETS["windows_amd64"].archive]
    assert sorted(p.name for p in inst.iterdir()) == ["bin", "install.json", "mutagen",
                                                      "tsm-setup.ps1", "uninstall.ps1", "venv"]
    assert [p.name for p in (inst / "bin").iterdir()] == ["tsm.exe"]
    info = json.loads((inst / "install.json").read_text("utf-8"))
    assert info["package"]["version"] == "0.1.0" and info["mutagen"]["executable"] == str(exe)
    assert info["git"]["ssh_dir"].endswith(r"usr\bin")
    for line in ("ok  python: 3.13", f"ok  instalação: {inst} (0.1.0", f"ok  mutagen: {exe}",
                 "ok  versão: 0.18.1", "ok  ssh-keygen:", "ok  git:", "ok  daemon: parado",
                 "ok  dispositivo: não cadastrado"):
        assert line in out, line
    assert "ERRO" not in out
    assert "wheels: instaladas sem rede" in out and "venv: criada" in out
    assert "próximo passo: tsm enroll" in out
    assert not home.exists()  # o doctor antes do cadastro não cria nada
    assert _tsm(inst, home, "--version").strip() == "tsm 0.1.0"

    bundle.mirror.requests.clear()
    mtime = (inst / "venv" / "pyvenv.cfg").stat().st_mtime_ns
    code, out, err, again = bundle.run("install.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                       home=home)
    assert code == 0, err
    assert bundle.mirror.requests == []
    assert "venv: reaproveitada" in out and "já instalado" in out
    assert (inst / "venv" / "pyvenv.cfg").stat().st_mtime_ns == mtime
    print(f"\ntempos: instalação nova {fresh:.1f} s, reinstalação {again:.1f} s")


def test_reinstall_stops_the_daemon_and_refuses_a_busy_folder(bundle):
    inst, home, (code, _, err, _) = _install(bundle, "busy")
    assert code == 0, err
    _start_daemon(inst, home)
    assert any("mutagen.exe" in p for p in _processes_under(inst))
    code, out, err, _ = bundle.run("install.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                   home=home)
    assert code == 0, err
    assert "daemon do Mutagen parado (1 processo(s))" in out
    assert _processes_under(inst) == []

    sleeper = subprocess.Popen([str(inst / "venv" / "Scripts" / "python.exe"), "-c",
                                "import time; time.sleep(120)"])
    try:
        before = (inst / "install.json").read_bytes()
        deadline = time.monotonic() + 30
        while not _processes_under(inst) and time.monotonic() < deadline:
            time.sleep(0.2)
        code, out, err, _ = bundle.run("install.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                       home=home)
        assert code == 3
        assert "processos rodando a partir de" in err and str(sleeper.pid) in err
        assert (inst / "install.json").read_bytes() == before
        code, _, err, _ = bundle.run("uninstall.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                     home=home)
        assert code == 3 and inst.exists()
    finally:
        sleeper.kill()
        sleeper.wait()


def test_tampered_mirror_leaves_nothing(bundle):
    archive = pins.ASSETS["windows_amd64"].archive
    data = bytearray((bundle.mirror.root / archive).read_bytes())
    data[len(data) // 2] ^= 0xFF
    bundle.mirror.override[archive] = bytes(data)
    try:
        inst, _, (code, out, err, _) = _install(bundle, "tampered")
    finally:
        bundle.mirror.override.clear()
    assert code == 1
    assert "hash do download não confere" in out + err
    assert "instalação incompleta removida" in err
    assert not inst.exists()


def test_prerequisites_and_refusals(bundle):
    root = bundle.base / "prereq"
    root.mkdir(0o700)
    inst = root / "tsm"
    code, _, err, _ = bundle.run("install.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                 "-Python", str(root / "nao-existe" / "python.exe"))
    assert code == 2 and "Python não encontrado" in err
    (root / "git-vazio").mkdir()
    code, _, err, _ = bundle.run("install.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                 "-GitRoot", str(root / "git-vazio"))
    assert code == 2 and "Git for Windows incompleto" in err
    foreign = root / "alheia"
    foreign.mkdir()
    (foreign / "dados.txt").write_text("de outro programa", "utf-8")
    code, _, err, _ = bundle.run("install.ps1", "-InstallDir", str(foreign), "-NoPathUpdate")
    assert code == 3 and "não é uma instalação do tsm" in err
    assert sorted(p.name for p in foreign.iterdir()) == ["dados.txt"]
    code, _, err, _ = bundle.run("uninstall.ps1", "-InstallDir", str(foreign), "-NoPathUpdate")
    assert code == 3 and (foreign / "dados.txt").exists()
    assert not inst.exists()

    altered = root / "pacote-alterado"
    shutil.copytree(bundle.dir, altered)
    (altered / "requirements.txt").write_bytes(b"tsm-client\n")
    code, _, err, _ = bundle.run("install.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                 script_dir=altered)
    assert code == 3 and "hash de requirements.txt não confere" in err
    assert not inst.exists()


# ---------------------------------------------------------------- ponta a ponta


@pytest.fixture(scope="module")
def srv(tmp_path_factory) -> Iterator[Server]:
    s = Server(tmp_path_factory.mktemp("tsm-install-manager"))
    s.cli("migrate")
    s.cli("init-project", "--project", "demo", "--from", str(DEMO))
    s.start()
    try:
        yield s
    finally:
        s.stop()


def test_installed_tsm_end_to_end(bundle, srv):
    admin = Pc(bundle.base / "admin", 1, srv)
    boot = json.loads(srv.cli("bootstrap-admin", "--project", "demo", "--json").stdout)
    res = admin.json("enroll", "--manager", admin.url, "--invite", boot["code"], "--name",
                     "Admin")
    srv.cli("requests", "approve", res["device_id"], "--fingerprint", res["fingerprint"])
    admin.json("bind", "--project", "demo", "--local", str(admin.work))

    inst, home, (code, _, err, _) = _install(bundle, "e2e")
    assert code == 0, err
    work = bundle.base / "e2e" / "work"
    inv = admin.json("admin", "invite", "create", "--project", "demo")
    res = json.loads(_tsm(inst, home, "enroll", "--manager", admin.url, "--invite", inv["code"],
                          "--name", "Instalado", "--json"))
    admin.tsm("admin", "requests", "approve", res["device_id"], "--fingerprint",
              res["fingerprint"])
    try:
        out = _tsm(inst, home, "doctor")
        for line in (f"ok  mutagen: {pins.executable_path(inst)}", "ok  chave do dispositivo:",
                     "(acesso só do usuário)", "ok  manager: http://127.0.0.1", "ok  health: ok"):
            assert line in out, out
        _tsm(inst, home, "bind", "--project", "demo", "--local", str(work))
        running = _processes_under(inst)
        assert any(p.endswith(str(pins.executable_path(inst))) for p in running), running
        text = (work / SPELLS).read_bytes() + b"\n-- editado no PC instalado\n"
        (work / SPELLS).write_bytes(text)
        assert "publicado: r2" in _tsm(inst, home, "publish", "--all", "-m", "pelo instalado")
        admin.tsm("pull", "--wait", "60")
        assert (admin.work / SPELLS).read_bytes() == text
        key = home / "ssh" / ".ssh" / "id_ed25519"
        key_hash = _sha(key)
    finally:
        _tsm(inst, home, "teardown", "--stop-daemon", ok=(0, 1, 2, 3, 5, 6))
        admin.tsm("teardown", "--stop-daemon", expect=None)

    code, out, err, _ = bundle.run("uninstall.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                   home=home)
    assert code == 0, err
    assert not inst.exists() and _sha(key) == key_hash
    assert "preservado: diretório do tsm" in out
    code, out, _, _ = bundle.run("uninstall.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                 home=home)
    assert code == 0 and "nada instalado" in out
    code, out, err, _ = bundle.run("uninstall.ps1", "-InstallDir", str(inst), "-NoPathUpdate",
                                   "-RemoveHome", home=home)
    assert code == 0, err
    assert not home.exists() and "revogar o dispositivo" in out


def test_remove_home_requires_the_marker(bundle):
    root = bundle.base / "marker"
    root.mkdir(0o700)
    other = root / "outra"
    other.mkdir()
    (other / "x.txt").write_text("x", "utf-8")
    code, _, err, _ = bundle.run("uninstall.ps1", "-InstallDir", str(root / "tsm"),
                                 "-NoPathUpdate", "-RemoveHome", "-TsmHome", str(other))
    assert code == 3 and ".tsm-home" in err and (other / "x.txt").exists()


def test_installed_files_match_the_bundle(bundle):
    with io.open(bundle.dir / "SHA256SUMS", encoding="ascii") as f:
        listed = dict(line.split("  ")[::-1] for line in f.read().splitlines())
    for name in ("uninstall.ps1", "tsm-setup.ps1"):
        assert _sha(bundle.dir / name) == listed[name]
