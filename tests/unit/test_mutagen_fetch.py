"""Download e conferência do Mutagen fixado (``tsm_client.adapters.mutagen.fetch``) com uma
release sintética: pins trocados, origem ``file:`` ou abridor falso."""

from __future__ import annotations

import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from tsm_client.adapters.mutagen import fetch, pins

PLATFORM = "windows_amd64"
EXE = b"MZ mutagen sintetico"


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _agents(names=("linux_arm64", "linux_amd64")) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name in names:
            data = f"agente {name}".encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


class Release:
    """Release sintética publicada em ``root`` com os pins apontando para ela."""

    def __init__(self, root: Path, monkeypatch, *, members=None, pin_exe=EXE,
                 pin_bundle=None):
        bundle = _agents()
        self.members = members or {"mutagen.exe": EXE, pins.AGENT_BUNDLE_NAME: bundle}
        self.archive_name = f"mutagen_{PLATFORM}_v{pins.MUTAGEN_VERSION}.zip"
        self.archive = _zip(self.members)
        self.sums = (f"{_h(self.archive)}  {self.archive_name}\n"
                     f"{'0' * 64}  outro.tar.gz\n").encode()
        root.mkdir(parents=True, exist_ok=True)
        (root / pins.SHA256SUMS_NAME).write_bytes(self.sums)
        (root / self.archive_name).write_bytes(self.archive)
        self.root = root
        self.base_url = root.as_uri()
        monkeypatch.setattr(pins, "SHA256SUMS_SHA256", _h(self.sums))
        assets = dict(pins.ASSETS)
        assets[PLATFORM] = pins.ReleaseAsset(
            platform=PLATFORM, archive=self.archive_name, archive_sha256=_h(self.archive),
            executable="mutagen.exe",
            extracted_sha256={"mutagen.exe": _h(pin_exe),
                              pins.AGENT_BUNDLE_NAME: _h(pin_bundle or bundle)})
        monkeypatch.setattr(pins, "ASSETS", assets)
        self.requests: list[str] = []

    def opener(self, url: str) -> bytes:
        self.requests.append(url.rsplit("/", 1)[-1])
        return fetch.download(url)


@pytest.fixture
def release(tmp_path, monkeypatch):
    return Release(tmp_path / "release", monkeypatch)


def _install(tmp_path, release, **kw):
    return fetch.install(tmp_path / "tools", PLATFORM, base_url=release.base_url,
                         opener=release.opener, log=lambda _m: None, **kw)


def test_installs_from_a_file_url_and_verifies(tmp_path, release):
    exe = _install(tmp_path, release)
    assert exe == pins.executable_path(tmp_path / "tools", PLATFORM)
    assert exe.read_bytes() == EXE
    assert (exe.parent / pins.AGENT_BUNDLE_NAME).is_file()
    assert release.requests == [pins.SHA256SUMS_NAME, release.archive_name]
    assert not exe.parent.with_name(exe.parent.name + ".partial").exists()


def test_second_run_downloads_nothing(tmp_path, release):
    _install(tmp_path, release)
    release.requests.clear()
    _install(tmp_path, release)
    assert release.requests == []


def test_tampered_installed_file_is_replaced(tmp_path, release):
    exe = _install(tmp_path, release)
    exe.write_bytes(b"trocado")
    release.requests.clear()
    _install(tmp_path, release)
    assert exe.read_bytes() == EXE
    assert release.requests == [pins.SHA256SUMS_NAME, release.archive_name]


def test_trust_existing_keeps_a_present_executable(tmp_path, release):
    exe = pins.executable_path(tmp_path / "tools", PLATFORM)
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"outro")
    release.requests.clear()
    _install(tmp_path, release, trust_existing=True)
    assert release.requests == []
    assert exe.read_bytes() == b"outro"


def test_force_downloads_again(tmp_path, release):
    _install(tmp_path, release)
    release.requests.clear()
    _install(tmp_path, release, force=True)
    assert len(release.requests) == 2


@pytest.mark.parametrize(("tamper", "message"), [
    ("sums", "SHA256SUMS não confere"),
    ("archive", "hash do download não confere"),
])
def test_tampered_release_is_refused_and_nothing_installed(tmp_path, release, tamper, message):
    name = pins.SHA256SUMS_NAME if tamper == "sums" else release.archive_name
    path = release.root / name
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(fetch.FetchError, match=message):
        _install(tmp_path, release)
    assert not pins.install_dir(tmp_path / "tools", PLATFORM).exists()


def test_pin_diverging_from_sums_is_refused(tmp_path, release, monkeypatch):
    asset = pins.ASSETS[PLATFORM]
    assets = dict(pins.ASSETS)
    assets[PLATFORM] = pins.ReleaseAsset(asset.platform, asset.archive, "1" * 64,
                                         asset.executable, asset.extracted_sha256)
    monkeypatch.setattr(pins, "ASSETS", assets)
    with pytest.raises(fetch.FetchError, match="pin diverge do SHA256SUMS"):
        _install(tmp_path, release)


def test_extracted_file_with_other_hash_is_refused(tmp_path, monkeypatch):
    release = Release(tmp_path / "release", monkeypatch, pin_exe=b"o fixado era outro")
    with pytest.raises(fetch.FetchError, match="mutagen.exe: hash do arquivo extraído"):
        _install(tmp_path, release)
    dest = pins.install_dir(tmp_path / "tools", PLATFORM)
    assert not dest.exists()
    assert not dest.with_name(dest.name + ".partial").exists()


def test_bundle_without_required_agents_is_refused(tmp_path, monkeypatch):
    bundle = _agents(("linux_amd64",))
    release = Release(tmp_path / "release", monkeypatch,
                      members={"mutagen.exe": EXE, pins.AGENT_BUNDLE_NAME: bundle},
                      pin_bundle=bundle)
    with pytest.raises(fetch.FetchError, match="pacote de agentes sem"):
        _install(tmp_path, release)


@pytest.mark.parametrize("name", ["../fora.exe", "sub/mutagen.exe", "/abs.exe", "a\\b.exe"])
def test_suspicious_member_names_are_refused(name):
    with pytest.raises(fetch.FetchError, match="entrada inesperada"):
        fetch.check_member_name(name)


def test_old_partial_directory_is_replaced(tmp_path, release):
    dest = pins.install_dir(tmp_path / "tools", PLATFORM)
    partial = dest.with_name(dest.name + ".partial")
    partial.mkdir(parents=True)
    (partial / "lixo").write_bytes(b"x")
    _install(tmp_path, release)
    assert not partial.exists()
    assert not (dest / "lixo").exists()


def test_mirror_keeps_the_original_files(tmp_path, release):
    mirror = tmp_path / "mirror"
    _install(tmp_path, release, mirror=mirror)
    assert (mirror / pins.SHA256SUMS_NAME).read_bytes() == release.sums
    assert (mirror / release.archive_name).read_bytes() == release.archive
    assert fetch.mirror_ok(mirror, pins.ASSETS[PLATFORM])
    release.requests.clear()
    _install(tmp_path, release, mirror=mirror)
    assert release.requests == []


def test_missing_mirror_downloads_without_touching_the_installation(tmp_path, release):
    exe = _install(tmp_path, release)
    marker = exe.parent / "em-uso"
    marker.write_bytes(b"x")  # uma reextração apagaria este arquivo
    release.requests.clear()
    mirror = tmp_path / "mirror"
    assert _install(tmp_path, release, mirror=mirror) == exe
    assert len(release.requests) == 2
    assert fetch.mirror_ok(mirror, pins.ASSETS[PLATFORM])
    assert marker.exists()


def test_installs_from_a_mirror_served_as_base_url(tmp_path, release):
    mirror = tmp_path / "mirror"
    _install(tmp_path, release, mirror=mirror)
    other = tmp_path / "other"
    exe = fetch.install(other, PLATFORM, base_url=mirror.as_uri(), log=lambda _m: None)
    assert exe.read_bytes() == EXE


def test_verify_sums_hook_receives_the_checked_file(tmp_path, release):
    seen = []
    _install(tmp_path, release, verify_sums=seen.append)
    assert seen == [release.sums]


def test_main_reports_refusals_with_code_1(tmp_path, release, capsys):
    (release.root / release.archive_name).write_bytes(b"adulterado")
    code = fetch.main(["--tools-dir", str(tmp_path / "tools"), "--platform", PLATFORM,
                       "--base-url", release.base_url])
    assert code == 1
    assert "hash do download não confere" in capsys.readouterr().err


def test_main_installs(tmp_path, release, capsys):
    code = fetch.main(["--tools-dir", str(tmp_path / "tools"), "--platform", PLATFORM,
                       "--base-url", release.base_url, "--mirror", str(tmp_path / "m")])
    assert code == 0
    assert "instalado em" in capsys.readouterr().out
    assert pins.executable_path(tmp_path / "tools", PLATFORM).is_file()


def test_unreachable_origin_is_code_1(tmp_path, capsys):
    code = fetch.main(["--tools-dir", str(tmp_path / "tools"), "--platform", PLATFORM,
                       "--base-url", (tmp_path / "nada").as_uri()])
    assert code == 1
    assert "erro:" in capsys.readouterr().err


def test_extract_agent_refusals_use_fetch_error(tmp_path):
    bundle = tmp_path / "a.tar.gz"
    bundle.write_bytes(_agents(("linux_amd64",)))
    with pytest.raises(fetch.FetchError, match="pacote de agentes sem linux_arm64"):
        fetch.extract_agent(bundle, "linux_arm64")
    with pytest.raises(fetch.FetchError, match="agente sem hash fixado"):
        fetch.extract_agent(bundle, "windows_amd64")


def test_mirror_dir_layout(tmp_path):
    expected = tmp_path / "mutagen" / "mirror" / f"v{pins.MUTAGEN_VERSION}"
    assert pins.mirror_dir(tmp_path) == expected
