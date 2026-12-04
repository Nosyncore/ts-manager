"""Download da versão fixada do Mutagen, conferência pelos hashes e extração.

A integridade vem só dos hashes fixados em ``pins.py``: o ``SHA256SUMS`` da release pelo
pin dele, o arquivo da plataforma pelo ``SHA256SUMS`` e pelo pin, e os arquivos extraídos
pelos pins (quando fixados). Por isso qualquer origem serve (``https://``, ``http://`` ou
``file:``), inclusive um espelho local com os arquivos originais da release.

Layout do destino: ``<tools>/mutagen/v<versão>/<plataforma>/`` (o mesmo do ``.tools`` do
repositório e da pasta de instalação do Client). A extração vai para ``<destino>.partial``
e só então troca o destino, por renomeação.

Uso: ``python -I -m tsm_client.adapters.mutagen.fetch --tools-dir <dir>
[--base-url <URL>] [--mirror <dir>] [--platform <plataforma>] [--force]``.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from tsm_client.adapters.mutagen import pins

Opener = Callable[[str], bytes]
Log = Callable[[str], None]

DOWNLOAD_TIMEOUT_S = 120


class FetchError(RuntimeError):
    """Download, conferência ou extração recusados; nada foi trocado no destino."""


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT_S) as resp:
        return resp.read()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            sums[parts[1].lstrip("*")] = parts[0].lower()
    return sums


def _join(base_url: str, name: str) -> str:
    return base_url.rstrip("/") + "/" + name


def installed_ok(dest: Path, asset: pins.ReleaseAsset, *, trust_existing: bool = False) -> bool:
    """Executável e pacote de agentes presentes; com hashes fixados, conferidos por eles."""
    exe = dest / asset.executable
    bundle = dest / pins.AGENT_BUNDLE_NAME
    if not exe.is_file() or not bundle.is_file():
        return trust_existing and exe.is_file()
    if trust_existing:
        return True
    return all((dest / name).is_file() and file_sha256(dest / name) == expected
               for name, expected in asset.extracted_sha256.items())


def mirror_ok(mirror: Path, asset: pins.ReleaseAsset) -> bool:
    sums, archive = mirror / pins.SHA256SUMS_NAME, mirror / asset.archive
    return (sums.is_file() and archive.is_file()
            and file_sha256(sums) == pins.SHA256SUMS_SHA256
            and file_sha256(archive) == asset.archive_sha256)


def check_member_name(name: str) -> None:
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or "/" in name.strip("/") or "\\" in name:
        raise FetchError(f"entrada inesperada no arquivo: {name!r}")


def _extract(asset: pins.ReleaseAsset, data: bytes, dest: Path) -> None:
    if asset.archive.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                check_member_name(info.filename)
            zf.extractall(dest)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            tf.extractall(dest, filter="data")


def agents_in_bundle(bundle: Path) -> set[str]:
    with tarfile.open(bundle, mode="r:gz") as tf:
        return {m.name for m in tf.getmembers()}


def extract_agent(bundle: Path, platform_name: str) -> bytes:
    """Bytes do agente ``platform_name`` do pacote de agentes, conferidos pelo hash fixado."""
    expected = pins.AGENT_SHA256.get(platform_name)
    if expected is None:
        raise FetchError(f"agente sem hash fixado: {platform_name}")
    with tarfile.open(bundle, mode="r:gz") as tf:
        try:
            member = tf.getmember(platform_name)
        except KeyError:
            raise FetchError(f"pacote de agentes sem {platform_name}") from None
        if not member.isfile():
            raise FetchError(f"{platform_name}: membro do pacote não é arquivo regular")
        f = tf.extractfile(member)
        assert f is not None  # arquivo regular
        data = f.read()
    if sha256(data) != expected:
        raise FetchError(f"{platform_name}: hash do agente não confere; abortando")
    return data


def install(tools_dir: Path, platform_name: str | None = None, *,
            base_url: str = pins.RELEASE_BASE_URL, opener: Opener = download,
            mirror: Path | None = None, force: bool = False, trust_existing: bool = False,
            verify_sums: Callable[[bytes], None] | None = None,
            log: Log = print) -> Path:
    """Garante a versão fixada em ``<tools_dir>`` e devolve o caminho do executável.

    Já instalada (hashes fixados conferidos ou, com ``trust_existing``, só presente) e com o
    espelho pedido completo → nada é baixado. ``verify_sums`` recebe o ``SHA256SUMS`` já
    conferido pelo pin (conferência adicional, como a assinatura GPG).
    """
    platform_name = platform_name or pins.host_platform()
    asset = pins.ASSETS[platform_name]
    dest = pins.install_dir(tools_dir, platform_name)
    exe = dest / asset.executable
    installed = not force and installed_ok(dest, asset, trust_existing=trust_existing)
    if installed and (mirror is None or mirror_ok(mirror, asset)):
        log(f"já instalado: {exe}")
        return exe

    log(f"Mutagen v{pins.MUTAGEN_VERSION} [{platform_name}] de {base_url}")
    sums_raw = opener(_join(base_url, pins.SHA256SUMS_NAME))
    if sha256(sums_raw) != pins.SHA256SUMS_SHA256:
        raise FetchError("SHA256SUMS não confere com o hash fixado; abortando")
    log("  SHA256SUMS: hash fixado confere")
    if verify_sums is not None:
        verify_sums(sums_raw)
    try:
        sums = parse_sums(sums_raw.decode("ascii"))
    except UnicodeDecodeError as exc:  # pragma: no cover - o pin já garante o conteúdo
        raise FetchError("SHA256SUMS ilegível") from exc
    if sums.get(asset.archive) != asset.archive_sha256:
        raise FetchError(f"{asset.archive}: pin diverge do SHA256SUMS; abortando")

    data = opener(_join(base_url, asset.archive))
    if sha256(data) != asset.archive_sha256:
        raise FetchError(f"{asset.archive}: hash do download não confere; abortando")
    log(f"  {asset.archive}: hash confere ({len(data) // (1 << 20)} MiB)")
    if mirror is not None:
        mirror.mkdir(parents=True, exist_ok=True)
        (mirror / pins.SHA256SUMS_NAME).write_bytes(sums_raw)
        (mirror / asset.archive).write_bytes(data)
        log(f"espelho em {mirror}")
    if installed:  # só faltava o espelho: a instalação (talvez em uso) não é tocada
        log(f"já instalado: {exe}")
        return exe

    staging = dest.with_name(dest.name + ".partial")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        _extract(asset, data, staging)
        for name, expected in asset.extracted_sha256.items():
            path = staging / name
            if not path.is_file() or file_sha256(path) != expected:
                raise FetchError(f"{name}: hash do arquivo extraído não confere; abortando")
        agents = agents_in_bundle(staging / pins.AGENT_BUNDLE_NAME)
        missing = [a for a in pins.REQUIRED_AGENTS if a not in agents]
        if missing:
            raise FetchError(f"pacote de agentes sem {missing}; abortando")
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    log(f"  agentes presentes: {', '.join(pins.REQUIRED_AGENTS)} (de {len(agents)})")

    if dest.exists():
        shutil.rmtree(dest)
    staging.rename(dest)
    log(f"instalado em {dest}")
    return exe


def main(argv: list[str] | None = None, *, opener: Opener = download) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m tsm_client.adapters.mutagen.fetch",
        description="Baixa e confere a versão fixada do Mutagen.")
    ap.add_argument("--tools-dir", type=Path, required=True)
    ap.add_argument("--platform", default=None, choices=sorted(pins.ASSETS))
    ap.add_argument("--base-url", default=pins.RELEASE_BASE_URL,
                    help="origem dos arquivos da release (padrão: release oficial)")
    ap.add_argument("--mirror", type=Path, default=None,
                    help="grava também os arquivos originais conferidos nesta pasta")
    ap.add_argument("--force", action="store_true", help="baixa mesmo se já instalado")
    args = ap.parse_args(argv)
    try:
        install(args.tools_dir.resolve(), args.platform, base_url=args.base_url,
                opener=opener, mirror=args.mirror.resolve() if args.mirror else None,
                force=args.force)
    except (FetchError, OSError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
