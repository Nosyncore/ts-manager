"""Baixa a versão fixada do Mutagen, confere a integridade e extrai em ``.tools/``.

Invólucro de ``tsm_client.adapters.mutagen.fetch`` para o repositório:
1. baixa ``SHA256SUMS`` e confere o hash fixado em ``pins.py``;
2. opcionalmente confere ``SHA256SUMS.gpg`` com uma chave fornecida (``--gpg-key``),
   usando um ``GNUPGHOME`` temporário (nunca o chaveiro pessoal);
3. baixa o arquivo da plataforma e confere o hash contra ``SHA256SUMS`` e contra o pin;
4. extrai, confere os hashes dos arquivos extraídos (quando fixados) e confirma
   que o pacote de agentes contém os agentes exigidos (``linux_arm64``).

Uso: ``python scripts/fetch_mutagen.py [--tools-dir .tools] [--platform windows_amd64]``

Um executável já presente não é baixado de novo (``--force`` reinstala). Com ``--mirror``,
grava também os arquivos originais conferidos em ``.tools/mutagen/mirror/v<versão>``
(espelho local usado pelos testes de instalação do Client). Com ``--base-url``, baixa de
outra origem (a integridade continua vindo dos hashes fixados).

Com ``--agent <plataforma> --agent-out <arquivo>``, grava também o agente dessa plataforma
(``linux_arm64``/``linux_amd64``), conferido pelo hash fixado em ``pins.AGENT_SHA256``,
para a imagem do servidor.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from tsm_client.adapters.mutagen import fetch, pins

REPO_ROOT = Path(__file__).resolve().parent.parent


def _download(url: str) -> bytes:
    return fetch.download(url)


def _verify_gpg(sums: bytes, signature: bytes, key_file: Path) -> None:
    gpg = shutil.which("gpg")
    if gpg is None:
        raise SystemExit("gpg não encontrado no PATH; não é possível verificar a assinatura")
    with tempfile.TemporaryDirectory(prefix="tsm-gnupg-") as home:
        env = {"GNUPGHOME": home, "PATH": str(Path(gpg).parent)}
        base = [gpg, "--batch", "--no-tty", "--homedir", home]
        subprocess.run([*base, "--import", str(key_file)], check=True, env=env, capture_output=True)
        sums_path = Path(home) / pins.SHA256SUMS_NAME
        sig_path = Path(home) / (pins.SHA256SUMS_NAME + ".gpg")
        sums_path.write_bytes(sums)
        sig_path.write_bytes(signature)
        out = subprocess.run(
            [*base, "--status-fd", "1", "--verify", str(sig_path), str(sums_path)],
            env=env,
            capture_output=True,
            text=True,
        )
        good = f"VALIDSIG {pins.SIGNING_KEY_FINGERPRINT}"
        if out.returncode != 0 or good not in out.stdout:
            raise SystemExit(f"assinatura GPG inválida/de outra chave:\n{out.stdout}{out.stderr}")


def extract_agent(bundle: Path, platform_name: str) -> bytes:
    """Bytes do agente ``platform_name`` do pacote de agentes, conferidos pelo hash fixado."""
    try:
        return fetch.extract_agent(bundle, platform_name)
    except fetch.FetchError as exc:
        raise SystemExit(str(exc)) from None


def write_agent(bundle: Path, platform_name: str, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(extract_agent(bundle, platform_name))
    print(f"  agente {platform_name}: hash fixado confere ({out})")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--tools-dir", type=Path, default=REPO_ROOT / ".tools")
    ap.add_argument("--platform", default=None, choices=sorted(pins.ASSETS))
    ap.add_argument("--base-url", default=pins.RELEASE_BASE_URL)
    ap.add_argument("--gpg-key", type=Path, default=None, help="chave pública oficial (opcional)")
    ap.add_argument("--force", action="store_true", help="reinstala mesmo se já existir")
    ap.add_argument("--mirror", action="store_true",
                    help="grava também os arquivos originais em <tools>/mutagen/mirror")
    ap.add_argument("--agent", default=None, choices=sorted(pins.AGENT_SHA256),
                    help="também grava o agente desta plataforma (exige --agent-out)")
    ap.add_argument("--agent-out", type=Path, default=None)
    args = ap.parse_args(argv)
    if (args.agent is None) != (args.agent_out is None):
        ap.error("--agent e --agent-out vão juntos")

    tools = args.tools_dir.resolve()
    platform_name = args.platform or pins.host_platform()

    def gpg_check(sums_raw: bytes) -> None:
        if args.gpg_key:
            sig = _download(pins.RELEASE_BASE_URL + pins.SHA256SUMS_NAME + ".gpg")
            _verify_gpg(sums_raw, sig, args.gpg_key)
            print(f"  SHA256SUMS.gpg: assinatura válida ({pins.SIGNING_KEY_FINGERPRINT})")
        else:
            print("  SHA256SUMS.gpg: não verificado (chave pública oficial não fornecida)")

    try:
        fetch.install(tools, platform_name, base_url=args.base_url,
                      opener=lambda url: _download(url),
                      mirror=pins.mirror_dir(tools) if args.mirror else None,
                      force=args.force, trust_existing=True, verify_sums=gpg_check)
    except fetch.FetchError as exc:
        raise SystemExit(str(exc)) from None
    if args.agent:
        write_agent(pins.install_dir(tools, platform_name) / pins.AGENT_BUNDLE_NAME,
                    args.agent, args.agent_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
