# Imagem de teste do Manager: a imagem do servidor (deploy/server/Dockerfile) mais só o
# apoio de teste. Contexto: esta pasta; BASE_IMAGE = imagem do servidor construída pelo teste.
#
# - socat para os relays de teste da API (o serve só escuta no loopback do contêiner);
# - tsm-box: o sshd sobe pela preparação do tsm-entrypoint, e o Manager é iniciado, parado
#   e derrubado pelos testes; reset do estado entre suítes.
# O sudo de falhas é gravado pelo próprio teste que o usa.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/*

COPY box.sh /usr/local/sbin/tsm-box
RUN chown root:root /usr/local/sbin/tsm-box && chmod 0755 /usr/local/sbin/tsm-box

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/local/sbin/tsm-box", "sshd"]
