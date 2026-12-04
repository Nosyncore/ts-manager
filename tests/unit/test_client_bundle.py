"""Pacote de instalação do Client (``scripts/build_client_bundle.py``) num repositório Git
temporário, com wheels sintéticas."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import zipfile
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT
from tsm_client import install


def _load():
    spec = importlib.util.spec_from_file_location("build_client_bundle_script",
                                                  REPO_ROOT / "scripts" / "build_client_bundle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = _load()
BOM = b"\xef\xbb\xbf"


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "core.autocrlf=false", *args], cwd=repo, check=True,
                   capture_output=True)


def _write(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def _repo(tmp_path: Path, *, client_version="0.1.0", init_version="0.1.0") -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _write(repo / "client/pyproject.toml",
           f'[project]\nname = "tsm-client"\nversion = "{client_version}"\n')
    _write(repo / "client/src/tsm_client/__init__.py", f'__version__ = "{init_version}"\n')
    _write(repo / "common/pyproject.toml", '[project]\nname = "tsm-common"\nversion = "0.2.0"\n')
    _write(repo / "common/src/tsm_common/__init__.py", '__version__ = "0.2.0"\n')
    for name in B.SCRIPTS:
        _write(repo / "deploy/client" / name, BOM + f"# {name}\n".encode())
    _write(repo / "deploy/client/README.md", "# leia\n")
    _write(repo / "server/fora.py", "x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "inicial")
    return repo


def _wheel(path: Path, name: str, version: str, extra: str = "") -> Path:
    dist = name.replace("-", "_")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(f"{dist}-{version}.dist-info/METADATA",
                    f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n{extra}")
    return path


def fake_wheels(requires_common="0.2.0", requires_python=">=3.13"):
    seen = {}

    def build(src: Path, out: Path) -> list[Path]:
        seen["src"] = sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file())
        out.mkdir(parents=True)
        return [_wheel(out / "tsm_common-0.2.0-py3-none-any.whl", "tsm-common", "0.2.0"),
                _wheel(out / "tsm_client-0.1.0-py3-none-any.whl", "tsm-client", "0.1.0",
                       f"Requires-Python: {requires_python}\n"
                       f"Requires-Dist: tsm-common=={requires_common}\n")]

    build.seen = seen
    return build


def _members(zip_path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(zip_path) as zf:
        return {n: zf.read(n) for n in zf.namelist()}


def test_builds_the_bundle(tmp_path):
    repo = _repo(tmp_path)
    builder = fake_wheels()
    logs = []
    target = B.build(repo, tmp_path / "dist", wheels=builder, log=logs.append)
    commit = subprocess.run(["git", "rev-parse", "--short=7", "HEAD"], cwd=repo,
                            capture_output=True, text=True, check=True).stdout.strip()
    stem = f"tsm-client-0.1.0-{commit}"
    assert target == tmp_path / "dist" / f"{stem}.zip"
    members = _members(target)
    names = sorted(n.split("/", 1)[1] for n in members)
    assert all(n.startswith(stem + "/") for n in members)
    assert names == sorted(["install.ps1", "uninstall.ps1", "tsm-setup.ps1", "README.txt",
                            "bundle.json", "requirements.txt", "SHA256SUMS",
                            "wheels/tsm_client-0.1.0-py3-none-any.whl",
                            "wheels/tsm_common-0.2.0-py3-none-any.whl"])
    files = {n.split("/", 1)[1]: d for n, d in members.items()}
    assert json.loads(files["bundle.json"]) == {
        "version": "0.1.0", "commit": commit, "min_python": "3.13", "tested_python": "3.13"}
    sums = dict(line.split("  ")[::-1] for line in files["SHA256SUMS"].decode().splitlines())
    assert set(sums) == set(files) - {"SHA256SUMS"}
    assert all(hashlib.sha256(files[n]).hexdigest() == h for n, h in sums.items())
    req = files["requirements.txt"].decode()
    wheel = files["wheels/tsm_client-0.1.0-py3-none-any.whl"]
    assert f"tsm-client==0.1.0 \\\n    --hash=sha256:{hashlib.sha256(wheel).hexdigest()}" in req
    assert req.index("tsm-common==0.2.0") < req.index("tsm-client==0.1.0")
    assert files["install.ps1"].startswith(BOM)
    assert "server/fora.py" not in builder.seen["src"]  # só client/, common/, deploy/client/
    assert "client/pyproject.toml" in builder.seen["src"]
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    assert (tmp_path / "dist" / f"{stem}.zip.sha256").read_text("ascii") == \
        f"{digest}  {stem}.zip\n"
    assert any(digest in line for line in logs)
    assert not list(repo.rglob("*.egg-info"))  # nada construído na árvore


def test_bundle_is_reproducible(tmp_path):
    repo = _repo(tmp_path)
    a = B.build(repo, tmp_path / "a", wheels=fake_wheels(), log=lambda m: None)
    b = B.build(repo, tmp_path / "b", wheels=fake_wheels(), log=lambda m: None)
    assert a.read_bytes() == b.read_bytes()


def test_dirty_tree_is_refused_unless_allowed(tmp_path):
    repo = _repo(tmp_path)
    _write(repo / "client/src/tsm_client/novo.py", "x = 2\n")  # novo, ainda sem git add
    with pytest.raises(B.BundleError, match="mudanças não registradas"):
        B.build(repo, tmp_path / "dist", wheels=fake_wheels(), log=lambda m: None)
    builder = fake_wheels()
    target = B.build(repo, tmp_path / "dist", allow_dirty=True, wheels=builder,
                     log=lambda m: None)
    assert target.name.endswith("-dirty.zip")
    assert "client/src/tsm_client/novo.py" in builder.seen["src"]  # o novo entra


def test_changes_outside_the_package_do_not_count(tmp_path):
    repo = _repo(tmp_path)
    _write(repo / "server/fora.py", "x = 3\n")
    assert not B.build(repo, tmp_path / "dist", wheels=fake_wheels(),
                       log=lambda m: None).name.endswith("-dirty.zip")


def test_script_without_bom_is_refused(tmp_path):
    repo = _repo(tmp_path)
    _write(repo / "deploy/client/install.ps1", "# sem BOM\n")
    _git(repo, "commit", "-qam", "sem bom")
    with pytest.raises(B.BundleError, match="sem BOM UTF-8"):
        B.build(repo, tmp_path / "dist", wheels=fake_wheels(), log=lambda m: None)


def test_version_mismatch_is_refused(tmp_path):
    repo = _repo(tmp_path, init_version="0.0.9")
    with pytest.raises(B.BundleError, match=r"pyproject.toml 0\.1\.0 × __version__ 0\.0\.9"):
        B.build(repo, tmp_path / "dist", wheels=fake_wheels(), log=lambda m: None)


@pytest.mark.parametrize(("builder", "message"), [
    (fake_wheels(requires_common="0.1.0"), "não de tsm-common==0.2.0"),
    (fake_wheels(requires_python=">=3.13,<4"), "Requires-Python inesperado"),
])
def test_wheel_checks(tmp_path, builder, message):
    repo = _repo(tmp_path)
    with pytest.raises(B.BundleError, match=message):
        B.build(repo, tmp_path / "dist", wheels=builder, log=lambda m: None)


def test_main_reports_refusal_with_code_3(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(B, "build", lambda *a, **k: (_ for _ in ()).throw(B.BundleError("x")))
    assert B.main(["--out", str(tmp_path)]) == 3
    assert "erro: x" in capsys.readouterr().err


def test_tested_python_matches_the_client():
    assert B.TESTED_PYTHON == ".".join(map(str, install.TESTED_PYTHON))
    assert B.min_python(">=3.13") == ".".join(map(str, install.MIN_PYTHON))


def test_repository_scripts_have_bom_and_versions_agree():
    B.check_scripts(REPO_ROOT / "deploy" / "client")
    assert B.check_versions(REPO_ROOT) == B.module_version(
        REPO_ROOT / "client" / "src" / "tsm_client" / "__init__.py")
