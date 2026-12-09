"""Servidor instalado num host (VM ou ensaio local), visto pelos PCs pelo túnel ou direto.

- ``Admin``: canal de administração do host com uma lista fechada de comandos, cada um
  registrado num arquivo local. Na VM, ``ssh <alias> sudo -n …`` (com ``UpdateHostKeys=no``:
  o ``known_hosts`` pessoal não muda); no ensaio, ``docker exec <contêiner do host> …``.
- ``RemoteContainer``/``RemoteBox``: o contêiner ``tsm-server`` pelo canal de administração,
  com a mesma interface que as suítes ``ssh`` usam (``sh``, ``cli``, ``rows``, logs), e a CLI
  do Manager pelo ``tsm-server-cli`` do host.
- ``RemotePc``: PC de teste nesta máquina, com a API por HTTPS e o SSH no host da URL da
  API (pelo túnel ou direto).
- ``ApiClient``: requisições diretas à API por HTTPS com a CA do servidor, para os
  dispositivos de ``tests.manager.identity_http.Device`` (casos de carga).
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import shlex
import ssl
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from tests.integration_ssh.conftest import Container
from tests.integration_ssh.device_box import BoxManager, BoxPc
from tests.manager.identity_http import Response

CONTAINER = "tsm-server"
STATE = "/srv/tsm"
READ_TOOLS = {"journalctl", "ss", "iptables", "getent", "sha256sum", "date", "find",
              "systemctl"}


class AdminRefused(Exception):
    """Comando fora da lista fechada do canal de administração."""


def expected_peer_ip(environ: Mapping[str, str]) -> str | None:
    """``TSM_REMOTE_SERVER_PEER_IP``: IP de origem que o Manager tem de registrar (acesso
    direto, sem túnel); ausente ou vazio, nada é comparado. Aceita a linha inteira do
    ``SSH_CLIENT`` (``<ip> <porta> <porta>``) de uma conexão de administração."""
    raw = (environ.get("TSM_REMOTE_SERVER_PEER_IP") or "").strip()
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw.split()[0]))
    except ValueError:
        raise ValueError(f"TSM_REMOTE_SERVER_PEER_IP não é um endereço IP: {raw!r}") from None


def load_enabled(environ: Mapping[str, str]) -> bool:
    """``TSM_REMOTE_SERVER_LOAD``: ``1`` liga os casos de carga (tráfego diferencial e
    concorrência); ausente, vazio ou ``0``, pulados."""
    raw = (environ.get("TSM_REMOTE_SERVER_LOAD") or "").strip()
    if raw in ("", "0"):
        return False
    if raw == "1":
        return True
    raise ValueError(f"TSM_REMOTE_SERVER_LOAD aceita só 0 ou 1: {raw!r}")


def traffic_bytes(environ: Mapping[str, str]) -> int:
    """``TSM_REMOTE_SERVER_TRAFFIC_MB``: tamanho do arquivo do tráfego diferencial, de 1 a
    90 MiB (abaixo do limite de 100 MiB por arquivo com os acréscimos no fim do arquivo);
    padrão 50, o mesmo do teste no contêiner."""
    raw = (environ.get("TSM_REMOTE_SERVER_TRAFFIC_MB") or "").strip() or "50"
    if not raw.isdigit() or not 1 <= int(raw) <= 90:
        raise ValueError(f"TSM_REMOTE_SERVER_TRAFFIC_MB fora de 1-90: {raw!r}")
    return int(raw) * 1024 * 1024


class ApiClient:
    """API do Manager por HTTPS, com a CA do servidor; mesma interface do ``Http`` dos
    testes de identidade (``request``, ``get``, ``post``)."""

    def __init__(self, api: str, ca: Path) -> None:
        url = urlsplit(api)
        if url.scheme != "https" or not url.hostname:
            raise ValueError(f"URL da API precisa ser https://: {api!r}")
        self.host = url.hostname
        self.port = url.port or 443
        self.ca = ca

    def request(self, method: str, path: str, *, token: str | None = None,
                body: Any = None) -> Response:
        context = ssl.create_default_context(cafile=str(self.ca))
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=120,
                                           context=context)
        try:
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            data = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=data, headers=headers)
            r = conn.getresponse()
            raw = r.read()
            try:
                payload = json.loads(raw) if raw else None
            except ValueError:
                payload = raw.decode("utf-8", "replace")
            return Response(r.status, {k.lower(): v for k, v in r.getheaders()}, payload)
        finally:
            conn.close()

    def get(self, path: str, token: str | None = None) -> Response:
        return self.request("GET", path, token=token)

    def post(self, path: str, body: Any = None, token: str | None = None) -> Response:
        return self.request("POST", path, token=token,
                            body=body if body is not None else {})


def allowed(argv: list[str]) -> bool:
    """Lista fechada: ``tsm-server-cli``, ``docker`` só sobre o contêiner ``tsm-server`` e
    leituras do host (``journalctl -u tsm-server``, ``ss``, ``iptables -S``, ``getent``,
    ``sha256sum``, ``date``, ``find`` sob ``/srv/tsm/projects`` e ``systemctl show``)."""
    if not argv:
        return False
    tool, rest = argv[0], argv[1:]
    if tool == "tsm-server-cli":
        return True
    if tool == "docker":
        if rest[:1] == ["exec"]:
            i = 1
            while i < len(rest) and rest[i].startswith("-"):
                i += 2 if rest[i] in ("-u", "--user", "-e") else 1
            return i < len(rest) and rest[i] == CONTAINER
        if rest[:1] in (["logs"], ["inspect"]):
            return rest[-1] == CONTAINER
        return False
    if tool not in READ_TOOLS:
        return False
    if tool == "journalctl":
        return rest[:2] == ["-u", "tsm-server"]
    if tool == "iptables":
        return "-S" in rest and not any(a in rest for a in ("-A", "-D", "-I", "-F", "-X"))
    if tool == "find":
        return bool(rest) and rest[0].startswith(f"{STATE}/projects/") and not any(
            a in ("-delete", "-exec", "-execdir", "-ok", "-fprint") for a in rest)
    if tool == "systemctl":
        return rest[:1] in (["show"], ["is-active"])
    return True


@dataclass
class Admin:
    prefix: list[str]
    log: Path
    via_ssh: bool

    @classmethod
    def from_env(cls, log: Path) -> Admin | None:
        alias = os.environ.get("TSM_REMOTE_ADMIN_ALIAS")
        box = os.environ.get("TSM_REMOTE_ADMIN_DOCKER")
        if alias:
            ssh = os.environ.get("TSM_SSH_PATH", r"C:\Program Files\Git\usr\bin")
            exe = Path(ssh) / "ssh.exe"
            return cls([str(exe if exe.exists() else Path(ssh) / "ssh"), "-o",
                        "UpdateHostKeys=no", "-o", "BatchMode=yes", alias], log, True)
        if box:
            return cls(["docker", "exec", "-i", box], log, False)
        return None

    def run(self, argv: list[str], *, input: str | None = None, check: bool = True,
            timeout: float = 600) -> subprocess.CompletedProcess[str]:
        if not allowed(argv):
            raise AdminRefused(shlex.join(argv))
        with self.log.open("a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {shlex.join(argv)}\n")
        full = ([*self.prefix, "sudo -n " + shlex.join(argv)] if self.via_ssh
                else [*self.prefix, *argv])
        r = subprocess.run(full, input=input, capture_output=True, encoding="utf-8",
                           errors="replace", timeout=timeout, check=False)
        if check and r.returncode != 0:
            raise AssertionError(f"{shlex.join(argv)}: {r.returncode}\n{r.stdout}{r.stderr}")
        return r


@dataclass
class RemoteContainer(Container):
    admin: Admin = field(default=None)  # type: ignore[assignment]

    def sh(self, script: str, *, user: str = "root", input: str | None = None,
           check: bool = True, timeout: float = 120) -> subprocess.CompletedProcess[str]:
        return self.admin.run(["docker", "exec", "-i", "-u", user, CONTAINER, "sh", "-c",
                               script], input=input, check=check, timeout=timeout)


class RemoteBox(BoxManager):
    """O Manager do host: CLI pelo ``tsm-server-cli``, logs pelo ``docker logs`` do host."""

    c: RemoteContainer

    def cli(self, *args: str, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
        r = self.c.admin.run(["tsm-server-cli", *args], check=False)
        assert r.returncode in ok, f"tsm-server-cli {args}: {r.returncode}\n{r.stdout}{r.stderr}"
        return r

    def sshd_log(self, since: str | None = None) -> str:
        r = self.c.admin.run(["docker", "logs", *(["--since", since] if since else []),
                              CONTAINER], check=False)
        return r.stdout + r.stderr

    def journal(self, since: str) -> str:
        return self.c.admin.run(["journalctl", "-u", "tsm-server", "--since", since,
                                 "--no-pager", "-o", "cat"]).stdout

    def host_now(self) -> str:
        return self.c.admin.run(["date", "-u", "+%Y-%m-%d %H:%M:%S UTC"]).stdout.strip()


class RemotePc(BoxPc):
    """PC de teste: API por HTTPS na URL do túnel (transporte real do ``tsm``)."""

    def __init__(self, *a, api: str, **kw) -> None:
        super().__init__(*a, **kw)
        self.api = api
        self.transport = None

    @property
    def url(self) -> str:
        return self.api

    def secrets(self) -> list[str]:
        """Token da sessão (``session.json``): não pode aparecer nos logs. Os ids do
        dispositivo e do servidor, também guardados ali, aparecem nas linhas do Manager."""
        path = self.home_dirs.session_file
        if not path.exists():
            return []
        token = json.loads(path.read_text("utf-8")).get("token")
        return [token] if isinstance(token, str) and token else []
