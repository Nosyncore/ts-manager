# Imagem do servidor do TS Manager (linux/arm64 na VM; linux/amd64 só para testes rápidos).
#
# Contexto de build: a árvore do repositório (git archive do commit) mais agent/mutagen-agent,
# o agente extraído do pacote fixado do Mutagen por scripts/fetch_mutagen.py --agent e
# conferido de novo aqui pelo hash recebido em AGENT_SHA256:
#
#   docker build -f deploy/server/Dockerfile --build-arg AGENT_SHA256=<hash fixado> \
#     --build-arg REVISION=<commit> -t tsm-server:<versão> <contexto>
#
# - sshd só das contas de dispositivo (gate de comandos, sem SFTP), com a chave de host no
#   estado (/srv/ts/ssh), nunca na imagem;
# - helper root em /usr/local/libexec/tsm-provision, chamado pelo Manager com sudo -n;
#   /etc/tsm/provision.json é gerado na subida a partir do modelo e da config do Manager;
# - gate de comandos e agente Mutagen fixado;
# - Manager numa venv com as dependências fixadas por hash (requirements.txt), como
#   tsm-manager;
# - tini como PID 1 e tsm-entrypoint: confere e prepara /srv/ts, migrate, sshd e Manager
#   supervisionados (se um sair, o contêiner encerra);
# - IDs fixos do tsm-manager e dos grupos: o estado em /srv/ts sobrevive à troca da imagem.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get -y upgrade \
 && apt-get install -y --no-install-recommends \
      openssh-server sudo python3 python3-venv git procps ca-certificates libcap2-bin tini \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 19000 tsm-manager \
 && groupadd -g 19001 tsm-devices \
 && groupadd -g 19002 tsm-readers \
 && groupadd -g 19003 tsm-ws \
 && useradd -u 19000 -g tsm-manager -G tsm-readers,tsm-ws -m -s /usr/sbin/nologin \
      tsm-manager \
 && mkdir -p /run/sshd \
 && rm -f /etc/ssh/ssh_host_*

COPY deploy/server/sshd_config /etc/ssh/sshd_config
COPY deploy/server/sudoers /etc/sudoers.d/tsm-provision
COPY deploy/server/provision.json /usr/local/share/tsm/provision.json
COPY deploy/server/tsm-entrypoint /usr/local/sbin/tsm-entrypoint
COPY server/helper/tsm-provision /usr/local/libexec/tsm-provision
COPY server/helper/tsm-ssh-gate /usr/local/libexec/tsm-ssh-gate
COPY agent/mutagen-agent /usr/local/lib/tsm/mutagen-agent

ARG AGENT_SHA256
RUN test -n "$AGENT_SHA256" \
 && echo "$AGENT_SHA256  /usr/local/lib/tsm/mutagen-agent" | sha256sum -c - \
 && chown root:root /etc/ssh/sshd_config /etc/sudoers.d/tsm-provision \
      /usr/local/share/tsm /usr/local/share/tsm/provision.json \
      /usr/local/sbin/tsm-entrypoint /usr/local/libexec/tsm-provision \
      /usr/local/libexec/tsm-ssh-gate /usr/local/lib/tsm /usr/local/lib/tsm/mutagen-agent \
 && chmod 0644 /etc/ssh/sshd_config /usr/local/share/tsm/provision.json \
 && chmod 0440 /etc/sudoers.d/tsm-provision \
 && chmod 0755 /usr/local/share/tsm /usr/local/sbin/tsm-entrypoint \
      /usr/local/libexec/tsm-provision /usr/local/libexec/tsm-ssh-gate \
      /usr/local/lib/tsm /usr/local/lib/tsm/mutagen-agent \
 && install -d -o root -g root -m 0755 /etc/tsm /etc/tsm/authorized_keys /srv/ts \
 && visudo -cf /etc/sudoers.d/tsm-provision \
 && ssh-keygen -q -t ed25519 -N '' -f /tmp/build_host_key \
 && sed 's#^HostKey .*#HostKey /tmp/build_host_key#' /etc/ssh/sshd_config \
      > /tmp/build_sshd_config \
 && sshd -t -f /tmp/build_sshd_config \
 && rm -f /tmp/build_host_key /tmp/build_host_key.pub /tmp/build_sshd_config

COPY deploy/server/requirements.txt /opt/tsm-src/requirements.txt
COPY common /opt/tsm-src/common
COPY server /opt/tsm-src/server
RUN python3 -m venv /opt/tsm-venv \
 && /opt/tsm-venv/bin/pip install --no-cache-dir --require-hashes --no-deps \
      -r /opt/tsm-src/requirements.txt \
 && /opt/tsm-venv/bin/pip install --no-cache-dir --no-deps --no-build-isolation \
      /opt/tsm-src/common /opt/tsm-src/server \
 && /opt/tsm-venv/bin/pip check \
 && rm -rf /opt/tsm-src

ARG REVISION=unknown
LABEL org.opencontainers.image.title="tsm-server" \
      org.opencontainers.image.revision="$REVISION"
VOLUME /srv/ts
EXPOSE 22 8443
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/sbin/tsm-entrypoint"]
