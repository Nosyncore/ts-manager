"""Capacidades do contêiner do servidor: ``--cap-drop ALL`` e só a lista de
``deploy/server/capabilities``.

Todas as suítes ``ssh`` sobre a imagem de teste já rodam com essa lista (sshd com privsep
e PAM, ``sudo``, helper, Manager e Mutagen). Aqui se confere a lista vista de dentro dos
contêineres (o de teste e o de produção) e, para cada capacidade, que um contêiner de
produção sem ela quebra algum passo da sonda: nenhuma está na lista sem necessidade. A
sonda inclui a subida pelo entrypoint (preparo de ``/srv/ts``, chave de host, ``migrate``,
``reconcile``, sshd e Manager), sob a lista testada, e os verbos do helper com UID fixo
(``groupadd``/``useradd --uid``), inclusive a criação de conta já desativada.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field

import pytest

from tests.integration.conftest import wait_until
from tests.integration_ssh.conftest import (
    CONTAINER_CAPABILITIES,
    HELPER,
    PLATFORM,
    MgrContainer,
    capability_args,
    docker,
    server_config,
    wait_server,
    write_server_config,
)
from tests.integration_ssh.device_box import GATE_MESSAGE, GATE_REFUSED

pytestmark = [pytest.mark.ssh, pytest.mark.timeout(3600)]

ACCOUNT = "tsm-d-0123456789ab"
DISABLED = "tsm-d-0123456789ac"
WS = "/srv/ts/projects/demo/workspaces"
KEY = "/root/probe_key"
SSH = (f"ssh -i {KEY} -o BatchMode=yes -o StrictHostKeyChecking=no "
       f"-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR {ACCOUNT}@127.0.0.1")
# Passo da sonda que falha sem cada capacidade (medido; ver o docstring do módulo).
NEEDED_BY = {
    "CHOWN": "subida",
    "DAC_OVERRIDE": "subida",  # o root abre manager/ (do tsm-manager, 0700) para criar logs/
    "FOWNER": "create-device",
    "KILL": "disable-device",
    "SETGID": "subida",
    "SETUID": "subida",
    "SYS_CHROOT": "login",
}


def caps_of(text: str, label: str) -> set[str]:
    """Capacidades de uma linha do ``capsh --print`` (``Current: cap_x,cap_y=ep``)."""
    for line in text.splitlines():
        if line.startswith(label):
            value = line.split(":", 1)[1] if label.endswith(":") else line.split("=", 1)[1]
            value = value.strip().removesuffix("=ep").removesuffix("=").strip()
            if value in ("", "="):
                return set()
            return {c.removeprefix("cap_").upper() for c in value.split(",")}
    raise AssertionError(f"{label} ausente:\n{text}")


# ---------------------------------------------------------------- contêiner das suítes


def test_container_runs_with_the_minimal_capabilities(mgr_container):
    c = mgr_container
    expected = set(CONTAINER_CAPABILITIES)
    root = c.sh("capsh --print").stdout
    assert caps_of(root, "Current:") == expected, root
    assert caps_of(root, "Bounding set") == expected, root
    for user in ("tsm-manager", "nobody"):
        assert caps_of(c.sh("capsh --print", user=user).stdout, "Current:") == set()
    status = c.sh("grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status").stdout.split()
    assert status == ["NoNewPrivs:", "0", "Seccomp:", "2"], status
    sysctl = c.sh("cat /proc/sys/net/ipv4/ip_unprivileged_port_start").stdout.strip()
    assert sysctl == "0"
    print(f"\ncapacidades do contêiner: {', '.join(sorted(expected))}")


def test_server_container_runs_with_the_minimal_capabilities(server_image):
    """Contêiner de produção (entrypoint completo): root com a lista, Manager sem nenhuma."""
    suffix = uuid.uuid4().hex[:8]
    name, volume = f"tsm-server-caps-{suffix}", f"tsm-server-caps-srv-{suffix}"
    c = MgrContainer(name, volume, 22, [])
    try:
        write_server_config(server_image, volume, server_config())
        docker("run", "-d", "--platform", PLATFORM, "--name", name, *capability_args(), "-v",
               f"{volume}:/srv/ts", server_image)
        wait_server(name)
        root = c.sh("capsh --print").stdout
        assert caps_of(root, "Current:") == set(CONTAINER_CAPABILITIES), root
        assert caps_of(root, "Bounding set") == set(CONTAINER_CAPABILITIES), root
        pid = c.sh("pgrep -o -u tsm-manager -f 'tsm-manager serve'").stdout.split()[0]
        lines = c.sh(f"cat /proc/{pid}/status").stdout.splitlines()
        status = dict(line.split(":", 1) for line in lines if ":" in line)
        assert int(status["CapEff"].strip(), 16) == 0, status["CapEff"]
        assert int(status["CapPrm"].strip(), 16) == 0, status["CapPrm"]
        assert status["NoNewPrivs"].strip() == "0" and status["Seccomp"].strip() == "2"
    finally:
        docker("rm", "-f", name, check=False)
        docker("volume", "rm", "-f", volume, check=False)


# ---------------------------------------------------------------- sonda


@dataclass
class Probe:
    steps: dict[str, str] = field(default_factory=dict)

    @property
    def failed(self) -> str | None:
        return next((s for s, r in self.steps.items() if r != "ok"), None)


def _step(probe: Probe, name: str, ok: bool, detail: str) -> bool:
    probe.steps[name] = "ok" if ok else detail.strip()[-300:] or "falhou"
    return ok


def run_probe(image: str, capabilities: tuple[str, ...]) -> Probe:
    """Subida pelo entrypoint (com o ``reconcile``), ``sudo`` + helper (os seis verbos, com UID
    fixo) e login SSH num contêiner de produção com ``capabilities``.

    Fora da sonda, com as capacidades padrão, só a entrada do operador (``etc/manager.json``).
    Para no primeiro passo que falha; os seguintes dependem dele.
    """
    suffix = uuid.uuid4().hex[:8]
    name, volume = f"tsm-mgr-probe-{suffix}", f"tsm-mgr-probe-srv-{suffix}"
    probe = Probe()
    c = MgrContainer(name, volume, 22, [])
    try:
        write_server_config(image, volume, server_config())
        docker("run", "-d", "--platform", PLATFORM, "--name", name,
               *capability_args(capabilities), "-v", f"{volume}:/srv/ts", image)
        try:
            wait_server(name)
            _step(probe, "subida", True, "")
        except (RuntimeError, AssertionError) as exc:
            _step(probe, "subida", False, str(exc))
            return probe
        c.sh(f"mkdir -p {WS} && chmod 0711 {WS}", user="tsm-manager")
        c.sh(f"ssh-keygen -q -t ed25519 -N '' -f {KEY}")
        key = " ".join(c.sh(f"cat {KEY}.pub").stdout.split()[:2])

        def helper(*argv: str, stdin: str = "") -> bool:
            r = c.sh(f"sudo -n {HELPER} " + " ".join(argv), user="tsm-manager", input=stdin,
                     check=False)
            reply = r.stdout.strip().splitlines()[-1:] or ["{}"]
            ok = r.returncode == 0 and json.loads(reply[0]).get("ok") is True
            return _step(probe, argv[0], ok, f"código {r.returncode}: {r.stdout}{r.stderr}")

        if not helper("create-device", ACCOUNT, "demo", "20001", stdin=key + "\n"):
            return probe
        r = c.sh(f"{SSH} true", check=False)
        ok = r.returncode == GATE_REFUSED and GATE_MESSAGE in r.stderr
        if not _step(probe, "login", ok, f"código {r.returncode}: {r.stderr}"):
            return probe
        docker("exec", "-d", "-u", ACCOUNT, name, "sleep", "600")
        wait_until(lambda: c.sh(f"pgrep -u {ACCOUNT}", check=False).returncode == 0, 30, 0.2,
                   "processo da conta")
        if not helper("disable-device", ACCOUNT):
            return probe
        if not helper("enable-device", ACCOUNT, stdin=key + "\n"):
            return probe
        r = c.sh(f"umask 077; echo x > ~/a; mkdir -p ~/d/e; echo y > ~/d/e/f; "
                 f"mkdir -p {WS}/{ACCOUNT}/tree/s && echo z > {WS}/{ACCOUNT}/tree/s/g",
                 user=ACCOUNT, check=False)
        if not _step(probe, "arquivos da conta", r.returncode == 0, r.stderr):
            return probe
        if not helper("delete-device", ACCOUNT, "demo"):
            return probe
        left = c.sh(f"ls -d /home/{ACCOUNT} {WS}/{ACCOUNT} 2>/dev/null; id {ACCOUNT} 2>&1",
                    check=False).stdout
        if not _step(probe, "conta removida", "no such user" in left and "/home" not in left,
                     left):
            return probe
        if not helper("create-disabled-device", DISABLED, "demo", "20002"):
            return probe
        r = c.sh(f"getent passwd {DISABLED}; getent shadow {DISABLED}", check=False)
        fields = [line.split(":") for line in r.stdout.splitlines()]
        ok = len(fields) == 2 and fields[0][2] == "20002" and fields[1][7] == "1"
        _step(probe, "conta desativada", ok, r.stdout + r.stderr)
        return probe
    finally:
        docker("rm", "-f", name, check=False)
        docker("volume", "rm", "-f", volume, check=False)


def test_probe_passes_with_the_list(server_image):
    probe = run_probe(server_image, CONTAINER_CAPABILITIES)
    assert probe.failed is None, probe.steps


@pytest.mark.parametrize("capability", sorted(CONTAINER_CAPABILITIES))
def test_each_capability_is_needed(server_image, capability):
    probe = run_probe(server_image, tuple(c for c in CONTAINER_CAPABILITIES
                                           if c != capability))
    print(f"\nsem {capability}: {probe.failed} → {probe.steps.get(probe.failed or '', '')!r}")
    assert probe.failed is not None, f"{capability} não é necessária: {probe.steps}"
    assert probe.failed == NEEDED_BY.get(capability), probe.steps
