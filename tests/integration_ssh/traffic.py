"""Medição do tráfego diferencial do Mutagen por um ``ProxyCommand`` contador.

O contador (``tests/fixtures/traffic/count_proxy.py``) repassa a conexão SSH de uma sessão e
grava os bytes enviados e recebidos num arquivo JSON. Só a config SSH gerenciada do teste
ganha o alias contado; a config pessoal não é tocada. Usado contra o contêiner ``sshd`` e
contra o servidor instalado (porta pública ou túnel).
"""

from __future__ import annotations

import json
import random
import statistics
import sys
import time
from collections.abc import Callable
from pathlib import Path

from tests.conftest import REPO_ROOT

COUNT_PROXY = REPO_ROOT / "tests" / "fixtures" / "traffic" / "count_proxy.py"
SPELLS = "data/scripts/spells.lua"
SEED = 20261126
REPEATS = 3
CASES = ("middle_edit", "append", "small_text_edit", "rewrite")


def counter_config(alias: str, *, host: str, port: int, user: str, identity: str,
                   counts: Path, host_key_alias: str | None = None) -> str:
    """Bloco ``Host`` com o contador como ``ProxyCommand`` (``identity`` relativo a ``~``)."""
    python = Path(sys.executable).as_posix()
    key_alias = f"  HostKeyAlias {host_key_alias}\n" if host_key_alias else ""
    return f"""Host {alias}
  HostName {host}
  Port {port}
  User {user}
{key_alias}  ProxyCommand "{python}" "{COUNT_PROXY.as_posix()}" %h %p "{counts.as_posix()}"
  IdentityFile {identity}
  IdentitiesOnly yes
  UserKnownHostsFile ~/.ssh/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  BatchMode yes
  PreferredAuthentications publickey
  ClearAllForwardings yes
  RequestTTY no
"""


def total(counts: Path) -> int:
    # o proxy troca o arquivo com os.replace; no Windows a leitura pode cair na troca
    deadline = time.monotonic() + 2
    while True:
        try:
            data = json.loads(counts.read_text("utf-8"))
            return int(data["sent"]) + int(data["received"])
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def stable_total(counts: Path, quiet: float = 1.5, timeout: float = 120) -> int:
    deadline = time.monotonic() + timeout
    last, since = total(counts), time.monotonic()
    while time.monotonic() < deadline:
        time.sleep(0.25)
        cur = total(counts)
        if cur != last:
            last, since = cur, time.monotonic()
        elif time.monotonic() - since >= quiet:
            return cur
    return last


def measure_differential(work: Path, counts: Path, flush: Callable[[], None], *,
               size: int = 50 * 1024 * 1024, idle_s: float = 12) -> dict:
    """Quatro casos com uma sessão de upload já ``watching`` pelo alias contado: poucos
    bytes no meio do arquivo grande (``middle_edit``), 1 MiB no fim (``append``), uma linha
    de um Lua pequeno (``small_text_edit``) e o arquivo grande inteiro novo (``rewrite``, a
    linha de base).

    ``flush`` espera o upload terminar. Grava ``data/big.bin`` com conteúdo de semente fixa
    (primeira sincronização fora da medição), mede o repouso (keepalives) numa janela de
    ``idle_s`` segundos e devolve, por caso, as três medições e a mediana, já sem o repouso.
    """
    rng = random.Random(SEED)
    big = work / "data" / "big.bin"
    big.parent.mkdir(parents=True, exist_ok=True)
    big.write_bytes(rng.randbytes(size))
    flush()
    stable_total(counts)
    t0, idle0 = time.monotonic(), total(counts)
    time.sleep(idle_s)
    idle_rate = (total(counts) - idle0) / (time.monotonic() - t0)

    def measure(action: Callable[[], None]) -> int:
        start_t = time.monotonic()
        start = stable_total(counts)
        action()
        flush()
        end = stable_total(counts)
        return max(0, int(end - start - idle_rate * (time.monotonic() - start_t)))

    def middle_edit() -> None:
        with open(big, "r+b") as fh:
            fh.seek(size // 2)
            fh.write(rng.randbytes(16))

    def append() -> None:
        with open(big, "ab") as fh:
            fh.write(rng.randbytes(1024 * 1024))

    def small_text_edit() -> None:
        p = work / SPELLS
        data = p.read_bytes()
        old, new = (b"level = 8,", b"level = 7,") if b"level = 8," in data else (
            b"level = 7,", b"level = 8,")
        p.write_bytes(data.replace(old, new, 1))

    def rewrite() -> None:
        big.write_bytes(rng.randbytes(size))

    results: dict[str, list[int]] = {k: [] for k in CASES}
    for _ in range(REPEATS):
        results["middle_edit"].append(measure(middle_edit))
        results["append"].append(measure(append))
        results["small_text_edit"].append(measure(small_text_edit))
    for _ in range(REPEATS):
        results["rewrite"].append(measure(rewrite))
    return {
        "file_bytes": big.stat().st_size, "idle_bytes_per_s": round(idle_rate, 1),
        "spells_bytes": (work / SPELLS).stat().st_size,
        **{k: {"runs": v, "median": int(statistics.median(v))} for k, v in results.items()},
    }
