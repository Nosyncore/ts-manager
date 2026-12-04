"""Gera o pacote de instalação do Client para Windows: ``dist/tsm-client-<versão>-<commit>.zip``.

Conteúdo (numa pasta com o mesmo nome do zip):

- ``wheels/``: ``tsm_common`` e ``tsm_client`` (``pip wheel --no-deps``), construídas numa pasta
  temporária a partir dos arquivos do Git de ``client/`` e ``common/`` (o build não deixa
  ``build/`` nem ``*.egg-info`` na árvore);
- ``requirements.txt``: as duas wheels com ``--hash=sha256:…`` (instaladas com
  ``--require-hashes``);
- ``install.ps1``, ``uninstall.ps1``, ``tsm-setup.ps1`` (UTF-8 com BOM: o Windows PowerShell
  5.1 lê um script sem BOM na página de código ANSI) e ``README.txt``;
- ``bundle.json``: versão, commit e as versões de Python mínima e testada;
- ``SHA256SUMS``: todos os arquivos acima (detecta corrupção; a origem do zip é conferida pelo
  SHA-256 dele, informado por outro canal).

O Mutagen não entra no pacote: o ``install.ps1`` o baixa da release oficial.

Uso: ``python scripts/build_client_bundle.py [--out dist] [--allow-dirty]``. Com mudanças não
registradas em ``client/``, ``common/`` ou ``deploy/client/``, recusa, salvo com
``--allow-dirty`` (o nome leva ``-dirty``).
"""

from __future__ import annotations

import argparse
import email.parser
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCES = ("client", "common", "deploy/client")
SCRIPTS = ("install.ps1", "uninstall.ps1", "tsm-setup.ps1")
BOM = b"\xef\xbb\xbf"
TESTED_PYTHON = "3.13"

GitRunner = Callable[[Sequence[str], Path], str]
WheelBuilder = Callable[[Path, Path], list[Path]]


class BundleError(RuntimeError):
    """Pacote recusado (árvore com mudanças, versões divergentes, script sem BOM…)."""


def run_git(args: Sequence[str], cwd: Path) -> str:
    out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True,
                         encoding="utf-8", check=False)
    if out.returncode != 0:
        raise BundleError(f"git {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout


def revision(repo: Path, git: GitRunner = run_git) -> tuple[str, bool, datetime]:
    """Commit curto, árvore com mudanças nos diretórios do pacote e data do commit (UTC)."""
    commit = git(["rev-parse", "--short=7", "HEAD"], repo).strip()
    status = git(["status", "--porcelain", "--untracked-files=all", "--", *SOURCES], repo)
    stamp = int(git(["log", "-1", "--format=%ct", "HEAD"], repo).strip())
    return commit, bool(status.strip()), datetime.fromtimestamp(stamp, UTC)


def source_files(repo: Path, git: GitRunner = run_git) -> list[str]:
    """Arquivos rastreados e novos (não ignorados) dos diretórios do pacote."""
    out = git(["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
               *SOURCES], repo)
    return sorted({f for f in out.split("\0") if f and (repo / f).is_file()})


def copy_sources(repo: Path, files: Sequence[str], dest: Path) -> None:
    for rel in files:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo / rel, target)


def pyproject_version(path: Path) -> tuple[str, str]:
    data = tomllib.loads(path.read_text("utf-8"))["project"]
    return data["name"], data["version"]


def module_version(path: Path) -> str:
    m = re.search(r'^__version__ = "([^"]+)"', path.read_text("utf-8"), re.M)
    if m is None:
        raise BundleError(f"{path}: __version__ ausente")
    return m.group(1)


def check_versions(src: Path) -> str:
    """Versão do pacote (a do ``tsm-client``); ``pyproject.toml`` e ``__version__`` iguais."""
    versions = {}
    for project, module in (("client", "tsm_client"), ("common", "tsm_common")):
        name, version = pyproject_version(src / project / "pyproject.toml")
        init = module_version(src / project / "src" / module / "__init__.py")
        if version != init:
            raise BundleError(f"{name}: pyproject.toml {version} × __version__ {init}")
        versions[project] = version
    return versions["client"]


def check_scripts(directory: Path) -> None:
    for name in SCRIPTS:
        path = directory / name
        if not path.is_file():
            raise BundleError(f"{path}: ausente")
        if not path.read_bytes().startswith(BOM):
            raise BundleError(f"{path}: sem BOM UTF-8 (o PowerShell 5.1 leria como ANSI)")


def pip_wheels(src: Path, out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    r = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "-q",
                        "--disable-pip-version-check", "-w", str(out), str(src / "common"),
                        str(src / "client")], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise BundleError(f"pip wheel falhou: {r.stderr.strip() or r.stdout.strip()}")
    return sorted(out.glob("*.whl"))


def wheel_metadata(path: Path) -> email.message.Message:
    with zipfile.ZipFile(path) as zf:
        names = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
        if len(names) != 1:
            raise BundleError(f"{path.name}: METADATA ausente")
        return email.parser.Parser().parsestr(zf.read(names[0]).decode("utf-8"))


def check_wheels(wheels: Sequence[Path]) -> tuple[dict[str, tuple[Path, str]], str]:
    """Wheels por nome (caminho e versão) e o ``Requires-Python`` do Client; o Client precisa
    depender exatamente do ``tsm-common`` construído junto."""
    found: dict[str, tuple[Path, str]] = {}
    meta = {}
    for w in wheels:
        m = wheel_metadata(w)
        found[m["Name"]] = (w, m["Version"])
        meta[m["Name"]] = m
    if set(found) != {"tsm-client", "tsm-common"}:
        raise BundleError(f"wheels inesperadas: {sorted(found)}")
    requires = [r.replace(" ", "") for r in meta["tsm-client"].get_all("Requires-Dist") or []]
    expected = f"tsm-common=={found['tsm-common'][1]}"
    if expected not in requires:
        raise BundleError(f"tsm-client depende de {requires}, não de {expected}")
    requires_python = meta["tsm-client"]["Requires-Python"] or ""
    return found, requires_python


def min_python(requires_python: str) -> str:
    m = re.fullmatch(r"\s*>=\s*(\d+\.\d+)\s*", requires_python)
    if m is None:
        raise BundleError(f"Requires-Python inesperado: {requires_python!r}")
    return m.group(1)


def requirements(found: dict[str, tuple[Path, str]]) -> str:
    lines = []
    for name in ("tsm-common", "tsm-client"):
        path, version = found[name]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{name}=={version} \\\n    --hash=sha256:{digest}\n")
    return "".join(lines)


def sha256sums(members: dict[str, bytes]) -> bytes:
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                   for name, data in sorted(members.items())).encode("ascii")


def write_zip(path: Path, prefix: str, members: dict[str, bytes], when: datetime) -> None:
    stamp = (max(when.year, 1980), when.month, when.day, when.hour, when.minute, when.second)
    tmp = path.with_name(path.name + ".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(members):
            info = zipfile.ZipInfo(f"{prefix}/{name}", date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, members[name])
    tmp.replace(path)


def build(repo: Path, out_dir: Path, *, allow_dirty: bool = False, git: GitRunner = run_git,
          wheels: WheelBuilder = pip_wheels, log: Callable[[str], None] = print) -> Path:
    commit, dirty, when = revision(repo, git)
    if dirty and not allow_dirty:
        raise BundleError(f"mudanças não registradas em {', '.join(SOURCES)}: registre-as ou "
                          "use --allow-dirty")
    with tempfile.TemporaryDirectory(prefix="tsm-bundle-") as tmp:
        src = Path(tmp) / "src"
        copy_sources(repo, source_files(repo, git), src)
        version = check_versions(src)
        scripts_dir = src / "deploy" / "client"
        check_scripts(scripts_dir)
        found, requires_python = check_wheels(wheels(src, Path(tmp) / "wheels"))
        bundle = {"version": version, "commit": commit + ("-dirty" if dirty else ""),
                  "min_python": min_python(requires_python), "tested_python": TESTED_PYTHON}
        members = {name: (scripts_dir / name).read_bytes() for name in SCRIPTS}
        members["README.txt"] = (scripts_dir / "README.md").read_bytes()
        members["bundle.json"] = (json.dumps(bundle, indent=2) + "\n").encode("utf-8")
        members["requirements.txt"] = requirements(found).encode("ascii")
        for path, _version in found.values():
            members[f"wheels/{path.name}"] = path.read_bytes()
        members["SHA256SUMS"] = sha256sums(members)
    stem = f"tsm-client-{version}-{bundle['commit']}"
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{stem}.zip"
    write_zip(target, stem, members, when)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (out_dir / f"{stem}.zip.sha256").write_text(f"{digest}  {target.name}\n", "ascii")
    log(f"pacote: {target}")
    log(f"SHA-256: {digest}  (informe por outro canal a quem for instalar)")
    if dirty:
        log("aviso: gerado com mudanças não registradas (-dirty); não distribuir")
    return target


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "dist")
    ap.add_argument("--allow-dirty", action="store_true")
    args = ap.parse_args(argv)
    try:
        build(REPO_ROOT, args.out.resolve(), allow_dirty=args.allow_dirty)
    except BundleError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
