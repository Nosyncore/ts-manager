# Servidor do TS Manager na VM

Procedimento de instalação do servidor num host Ubuntu 24.04 `aarch64` (a VM), feito a
partir de um PC com o repositório e o acesso administrativo à VM por um alias SSH pessoal
(nos exemplos, `ts-dev`). O servidor roda num contêiner (`tsm-server`) com o sshd das
contas de dispositivo, o helper de provisionamento e o Manager; o estado fica em
`/srv/tsm` no host. O sshd de administração do host e as regras de firewall do host não
são alterados.

Os comandos com `<` rodam no **Git Bash** (o PowerShell 5.1 não redireciona a entrada
padrão assim). Todo `ssh` ao host usa `-o UpdateHostKeys=no`, para não alterar o
`known_hosts` pessoal.

## O que fica no host

| Item | Origem |
|---|---|
| Docker Engine (`docker-ce`, `docker-ce-cli`, `containerd.io`, `docker-buildx-plugin`) nas versões fixadas em `tsm-host`, com `apt-mark hold` | `tsm-host docker` |
| `/etc/apt/keyrings/docker.asc`, `/etc/apt/sources.list.d/docker.sources`, `/etc/docker/daemon.json` | `tsm-host docker` |
| `/srv/tsm` (estado), `/srv/tsm/etc/manager.json` (config inicial) | `tsm-host install` |
| `/etc/systemd/system/tsm-server.service`, `tsm-backup.service`, `tsm-backup.timer` | `tsm-host install` |
| `/etc/default/tsm-server` (imagem, imagem anterior, endereço das portas, capacidades) | `tsm-host install` e `image` |
| `/usr/local/sbin/tsm-server-cli` | `tsm-host install` |
| imagem `tsm-server:<versão>-<commit>` (e a anterior) | `tsm-host image` |
| `/var/lib/tsm-host/installed.json` (o que foi instalado, para o `uninstall`) | `tsm-host` |
| `/var/lib/tsm-host/reset-<data>/` (banco e projetos tirados do estado, para desfazer) | `tsm-host reset-state` |

As portas 443 (API, HTTPS) e 2222 (SSH dos dispositivos) são publicadas pelo Docker no
endereço de `TSM_BIND` (`127.0.0.1` até a exposição). As portas publicadas pelo Docker
não passam pela cadeia `INPUT` do `iptables`: com elas no endereço externo, a barreira é a
lista de segurança da nuvem.

## Pré-requisitos

- Acesso administrativo ao host com `sudo` sem senha e a chave de host já confiada no
  `known_hosts` pessoal (em dúvida, conferir o fingerprint pelo console do provedor).
- No PC: o repositório num commit limpo, Git e o OpenSSH do Git for Windows.
- No host: saída para `download.docker.com`, Docker Hub, `github.com` (release do Mutagen)
  e PyPI.

## 1. Levantamento (só leitura)

```bash
ssh -o UpdateHostKeys=no ts-dev 'sudo python3 -I - check' < deploy/server/tsm-host > check-antes.txt
```

Nada é gravado no host. A saída é a linha de base para conferir cada etapa seguinte. No
console do provedor, conferir as regras de entrada (só a 22) e se o IPv4 público é
reservado ou efêmero (um IPv4 efêmero muda se a instância for recriada; ver "Troca do
IPv4").

## 2. Arquivo do commit

```bash
git archive --format=tar <commit> > tsm-<commit>.tar
sha256sum tsm-<commit>.tar
scp -o UpdateHostKeys=no tsm-<commit>.tar ts-dev:/var/tmp/
ssh -o UpdateHostKeys=no ts-dev 'sha256sum /var/tmp/tsm-<commit>.tar && mkdir /var/tmp/tsm-<commit> && tar -x -C /var/tmp/tsm-<commit> -f /var/tmp/tsm-<commit>.tar'
```

Os comandos seguintes rodam no host, a partir de `/var/tmp/tsm-<commit>`.

## 3. Docker

```bash
sudo python3 -I deploy/server/tsm-host docker --dry-run
sudo python3 -I deploy/server/tsm-host docker
```

Recusa (código 3) sem alterar nada se houver Docker de outra origem ou versão, pacotes
conflitantes, `/var/lib/docker` existente ou um `daemon.json` diferente; a remoção de um
Docker preexistente é decisão do operador. O `daemon.json` liga o `live-restore` e limita
os logs dos contêineres (`local`, 10 MiB × 3). Ninguém entra no grupo `docker`: os
comandos usam `sudo`.

**Desfazer:** `sudo python3 -I deploy/server/tsm-host uninstall docker` (remove pacotes,
arquivos, dados do Docker, o grupo `docker`, as cadeias `DOCKER*` do `iptables` e devolve o
`ip_forward` e a política do `FORWARD` anteriores, que o Docker troca para `DROP` ao ligar o
encaminhamento; recusa enquanto o servidor estiver instalado).

## 4. Host

```bash
sudo python3 -I deploy/server/tsm-host install --ssh-host <endereço SSH dos PCs> --project <projeto> --dry-run
sudo python3 -I deploy/server/tsm-host install --ssh-host <endereço SSH dos PCs> --project <projeto>
```

Recusa usuário ou grupo do host com ID 19000–19003 ou dentro de `provisioner.uid_range`
(20000–29999), `/srv/tsm` de outro dono ou com escrita de grupo/outros e arquivos
existentes com outro conteúdo (`--replace-units` troca units e `tsm-server-cli` de uma
versão anterior; `--keep-config` mantém a config existente). As units passam por
`systemd-analyze verify` antes do `daemon-reload`; o serviço fica habilitado, sem iniciar.

**Desfazer:** `sudo python3 -I deploy/server/tsm-host uninstall host` (para e remove units,
`tsm-server-cli`, `/etc/default/tsm-server` e as imagens; mantém `/srv/tsm`). Com
`--remove-state --confirm /srv/tsm`, apaga também o estado, se foi criado pelo `tsm-host`.

## 5. Imagem

```bash
sudo python3 -I deploy/server/tsm-host image /var/tmp/tsm-<commit>.tar --sha256 <hash>
```

Confere o hash, extrai num diretório temporário em `/var/tmp` (removido no fim), baixa o
agente do Mutagen da release oficial conferindo os hashes fixados no repositório, constrói
`tsm-server:<versão>-<commit>` e confere o rótulo com o commit. A imagem em uso passa a
ser a nova e a anterior fica registrada; imagens mais antigas são removidas. O serviço não
reinicia sozinho.

**Voltar para a imagem anterior:** `sudo python3 -I deploy/server/tsm-host image
--use-previous` e `sudo systemctl restart tsm-server`.

## 6. Certificado e subida

O contêiner não sobe sem o certificado (a unit desiste depois de cinco tentativas em
300 s; `journalctl -u tsm-server` mostra a instrução). Com o serviço parado:

```bash
sudo tsm-server-cli tls init --ip <IPv4 público> --ip 127.0.0.1
sudo systemctl reset-failed tsm-server
sudo systemctl start tsm-server
curl --cacert /srv/tsm/tls/ca.crt https://127.0.0.1/health
sudo tsm-server-cli tls status
```

O `tls init` mostra o fingerprint da CA, os endereços e a validade do certificado; o
`tls status` roda no contêiner em execução, por isso vem depois da subida. O `127.0.0.1`
no certificado permite usar o Manager pelo túnel de administração (seção 8).

### Distribuição da CA

```bash
ssh -o UpdateHostKeys=no ts-dev 'sudo cat /srv/tsm/tls/ca.crt' > manager-ca.crt
ssh -o UpdateHostKeys=no ts-dev 'sudo tsm-server-cli tls status'
```

O fingerprint mostrado pelo `tls status` é comparado com o que o `tsm enroll --ca-file
manager-ca.crt` mostra no PC. O `ca.crt` vai para os PCs junto com o convite; o
fingerprint, por outro canal.

### Chave da CA fora da VM

A chave da CA (`/srv/tsm/tls/ca/ca.key`, só root) não entra no backup. Uma cópia fica com
o operador, fora da VM:

```bash
ssh -o UpdateHostKeys=no ts-dev 'sudo cat /srv/tsm/tls/ca/ca.key' > ca.key
ssh -o UpdateHostKeys=no ts-dev 'sudo sha256sum /srv/tsm/tls/ca/ca.key'
sha256sum ca.key
```

No Windows, restringir a ACL do arquivo ao usuário (`icacls ca.key /inheritance:r
/grant:r "%USERNAME%:F"`). Quem tem essa chave emite certificados aceitos pelos PCs.

## 7. Projeto e administrador

```bash
sudo tsm-server-cli init-project --project <projeto> --from <diretório do host com a revisão inicial>
sudo tsm-server-cli bootstrap-admin --project <projeto> --json
```

O `tsm-server-cli` roda os comandos do Manager no contêiner como `tsm-manager` (`backup` e
`tls status`/`renew` como root; `tls init` e `restore` num contêiner de uma vez, com o
serviço parado) e acrescenta o `--config`. No `init-project`, o `--from` é um diretório
do host, copiado para um temporário no contêiner.

O `tsm-server-cli` repassa a entrada padrão ao contêiner (`docker -i`). Num script enviado
por `ssh … bash -s`, ele consumiria o restante do script: nesse caso, cada chamada leva
`</dev/null` (`sudo tsm-server-cli verify </dev/null`).

## 8. Túnel de administração

Com as portas só em `127.0.0.1` do host, o PC chega à API e ao SSH dos dispositivos por um
túnel:

```bash
ssh -o UpdateHostKeys=no -o ExitOnForwardFailure=yes -N -L 127.0.0.1:8443:127.0.0.1:443 -L 127.0.0.1:2222:127.0.0.1:2222 ts-dev
```

A URL do Manager fica `https://127.0.0.1:8443`, e o endereço SSH dos dispositivos na
config do Manager precisa ser `127.0.0.1` porta 2222 enquanto o acesso for só pelo túnel.
Para trocar esse endereço depois: `sudo python3 -I deploy/server/tsm-host config --ssh-host
<endereço> [--ssh-port <porta>]` e `sudo systemctl restart tsm-server` (só `ssh.host` e
`ssh.port` mudam; a saída mostra o comando que desfaz). Os PCs pegam o endereço novo com
`tsm manager set-url` ou `tsm bind --project <projeto>`.

## 9. Logs

- `journalctl -u tsm-server`: saída do contêiner (linhas `request` e `event` do Manager,
  sshd, recusas do gate e linhas do helper e do `sudo`, com o UID de quem as gerou);
- `sudo docker logs tsm-server`: a mesma saída, limitada pelo `daemon.json`;
- `/srv/tsm/manager/logs/provision.log`: o helper de provisionamento.

## 10. Backup

```bash
sudo python3 -I deploy/server/tsm-host install --keep-config --enable-backup
sudo systemctl start tsm-backup.service
systemctl list-timers tsm-backup.timer
```

O timer roda o backup todo dia às 04:00 no fuso da VM (`timedatectl`; UTC na imagem
Ubuntu da Oracle, 01:00 em Brasília), com até 30 min de atraso aleatório, mantém os 7 mais
recentes em `/srv/tsm/backups` e repete um backup perdido com a VM desligada.

**Cópia para o PC** (o arquivo leva a chave de host SSH, a chave TLS do servidor e o
banco, sem cifra; guardar no perfil do operador):

```bash
ssh -o UpdateHostKeys=no ts-dev 'sudo cat /srv/tsm/backups/<arquivo>.tar' > <arquivo>.tar
ssh -o UpdateHostKeys=no ts-dev 'sudo cat /srv/tsm/backups/<arquivo>.tar.sha256' > <arquivo>.tar.sha256
sha256sum -c <arquivo>.tar.sha256
```

**Conferência no PC, sem restaurar:** num contêiner de uma vez da mesma versão da imagem
(construída no PC pelos mesmos passos do `tsm-host image`, a partir do mesmo commit, ou a
do servidor), sem rede e só com os dois arquivos montados como leitura:

```bash
docker run --rm --network none \
  -v "$PWD/<arquivo>.tar:/backup/<arquivo>.tar:ro" \
  -v "$PWD/<arquivo>.tar.sha256:/backup/<arquivo>.tar.sha256:ro" \
  --entrypoint /opt/tsm-venv/bin/tsm-manager <imagem> \
  restore /backup/<arquivo>.tar --config /srv/ts/etc/manager.json --check
```

O `--config` é o caminho que a config tinha no servidor (`/srv/ts/etc/manager.json` no
contêiner); o `restore` recusa outro. A saída mostra o `server_id`, o esquema e o número de
entradas do arquivo, e nada é gravado. No Git Bash do Windows, rodar com
`MSYS_NO_PATHCONV=1` antes do `docker`: sem isso, o Git Bash troca os caminhos do contêiner
(`/opt/…`, `/backup/…`) por caminhos do Windows e o `docker run` falha.

## Exposição

Antes de abrir as portas: um backup restaurado em outra máquina com os PCs reconectando
(seção 10) e os controles conferidos pelo túnel. Depois, em ordem, conferindo cada passo:

1. Portas no endereço externo, ainda fechadas na lista de segurança da Oracle:

   ```bash
   sudo python3 -I deploy/server/tsm-host install --keep-config --enable-backup --bind 0.0.0.0 --dry-run
   sudo python3 -I deploy/server/tsm-host install --keep-config --enable-backup --bind 0.0.0.0
   sudo systemctl restart tsm-server
   ```

   O `--dry-run` mostra só o `/etc/default/tsm-server` e o registro. `ss -lnt` passa a
   mostrar `0.0.0.0:443` e `0.0.0.0:2222`; de fora, as duas portas continuam sem resposta.
   A lista de segurança é a única barreira: o DNAT do Docker acontece antes da `INPUT` do
   host, e o `REJECT` dela não vale para as portas publicadas.
2. No console da Oracle, na lista de segurança da sub-rede da VM (a mesma da regra da 22),
   duas regras de entrada com estado ("Stateless" desligado): origem `0.0.0.0/0`, TCP,
   porta de origem vazia, porta de destino `443` numa e `2222` na outra. A regra da 22 não
   muda.
3. Endereço SSH dos dispositivos na config do Manager:

   ```bash
   sudo python3 -I deploy/server/tsm-host config --ssh-host <IPv4 público> --dry-run
   sudo python3 -I deploy/server/tsm-host config --ssh-host <IPv4 público>
   sudo systemctl restart tsm-server
   sudo tsm-server-cli verify </dev/null
   ```

4. De fora: `/health` em `https://<IPv4 público>` com a CA (`curl --cacert ca.crt`; o
   `curl.exe` do Windows recusa a CA privada por não conseguir checar a revogação, então
   `--ssl-no-revoke` ou o `tsm doctor`), o banner SSH na 2222 e só 22, 443 e 2222
   respondendo numa varredura TCP.
5. Em cada PC: `tsm manager set-url https://<IPv4 público>` e `tsm up` (README do Client);
   o `tsm doctor` mostra a URL nova e a porta SSH aberta com a chave de host conferida.

Para desfazer: as duas regras removidas no console; `tsm-host config --ssh-host 127.0.0.1
--ssh-port 2222`, `tsm-host install --keep-config --enable-backup --bind 127.0.0.1` e
`systemctl restart tsm-server`; nos PCs, o túnel (seção 8) e `tsm manager set-url
https://127.0.0.1:8443`.

## Firewall do host

O Docker cria as próprias cadeias (`DOCKER*`) no `iptables`. Com o
`netfilter-persistent` instalado:

- nunca rodar `netfilter-persistent save` com o Docker ativo (gravaria as regras do Docker
  no `rules.v4`, restauradas no boot antes do Docker);
- evitar o `netfilter-persistent reload` com o Docker ativo. O efeito depende de
  `IPTABLES_RESTORE_NOFLUSH` em `/etc/default/netfilter-persistent`, mostrado pelo `check`
  em "reload sem flush":
  - sem `yes`: o reload refaz a tabela `filter` a partir do `rules.v4` e apaga as cadeias
    do Docker nela; as regras de DNAT continuam, mas o `REJECT` do `FORWARD` passa a barrar
    as portas publicadas até o Docker recriar as cadeias;
  - com `yes` (como na imagem Ubuntu da Oracle): o reload acrescenta as regras do
    `rules.v4` às atuais; as cadeias do Docker ficam, as regras do arquivo passam a
    aparecer em dobro e a política do `FORWARD` volta à do arquivo. O `REJECT` no fim do
    `FORWARD` continua barrando o encaminhamento que não é do Docker, e o próximo boot
    limpa as repetições;
- depois de um reload, `sudo systemctl restart docker` é seguro nos dois casos e
  necessário no primeiro.

## Reinícios

- Um reinício do `dockerd` (atualização do Docker, `systemctl restart docker`) encerra o
  `docker run` da unit, e o systemd recria o contêiner.
- O Docker só é atualizado por este procedimento (pacotes retidos com `apt-mark hold` e
  fora das atualizações automáticas do Ubuntu).
- As atualizações automáticas do Ubuntu instalam kernel e bibliotecas, mas não reiniciam a
  VM. O `check` mostra, na seção do sistema, o "kernel do próximo boot" e se há "reinício
  pendente" (com os pacotes que pedem o reinício).
- No reboot (`sudo systemctl reboot`), o `tsm-server` volta sozinho, depois do Docker (a
  unit depende dele); o `check` seguinte mostra as cadeias do Docker no firewall. O
  serviço fica fora do ar por cerca de 20 a 30 s; nos PCs, o Mutagen retoma as sessões
  sozinho com o daemon de pé, ou com `tsm up` depois de o PC também ter sido desligado.
- O limite da unit (cinco partidas em 300 s) conta também os `start` e `restart` manuais.
  Depois de várias trocas seguidas (`config`, `reset-state`, imagem), um `restart` pode
  ser recusado ("Start request repeated too quickly" no `journalctl -u tsm-server`):
  `sudo systemctl reset-failed tsm-server` e repetir.

## Troca do IPv4

Se o IPv4 público mudar (instância recriada), com a mesma CA:

```bash
sudo tsm-server-cli tls renew --ip <novo> --ip 127.0.0.1
sudo python3 -I deploy/server/tsm-host config --ssh-host <novo>
sudo systemctl restart tsm-server
```

Em cada PC, `tsm manager set-url https://<novo>` e `tsm up` (README do Client).

## Zerar o estado

Para recomeçar com o banco vazio, mantendo a CA, o certificado, a chave de host SSH, a
config e os backups (o `server_id` muda, e os PCs cadastrados deixam de valer):

```bash
sudo systemctl stop tsm-server
sudo python3 -I deploy/server/tsm-host reset-state --confirm /srv/tsm --dry-run
sudo python3 -I deploy/server/tsm-host reset-state --confirm /srv/tsm
sudo systemctl start tsm-server
sudo tsm-server-cli init-project --project <projeto> --from <diretório do host com a revisão inicial>
sudo tsm-server-cli verify
```

O `reset-state` recusa com o serviço ativo e move o banco e os projetos (`manager/` e
`projects/`) para `/var/lib/tsm-host/reset-<data>/` (só root). Para desfazer, com o serviço
parado: `tsm-host reset-state --confirm /srv/tsm --from /var/lib/tsm-host/reset-<data>` (o
estado que estiver no lugar vai para outro `reset-<data>/`). O `uninstall host
--remove-state` apaga também esses diretórios.

## Desfazer tudo

Na ordem inversa: timer e backups, `tsm-host uninstall host --remove-state --confirm
/srv/tsm`, `tsm-host uninstall docker`, e o `check` comparado com o da seção 1.
