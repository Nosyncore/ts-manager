# tsm — instalação do Client de terminal no Windows

Pacote `tsm-client-<versão>-<commit>.zip`, gerado por `scripts/build_client_bundle.py`. Instala o
`tsm` para o usuário atual, sem elevação, em `%LOCALAPPDATA%\Programs\tsm`.

## Pré-requisitos

- Windows 10 ou 11 de 64 bits, com o Windows PowerShell 5.1 (já incluído).
- Python 3.13 de 64 bits do python.org (com o launcher `py`) ou do gerenciador de instalação
  do Python (`py install 3.13`). Versões mais novas funcionam com o aviso "versão não testada";
  o Python da Microsoft Store não é suportado (ele redireciona as gravações em
  `%LOCALAPPDATA%`).
- Git for Windows (traz o `git`, o `ssh` e o `ssh-keygen` usados pelo `tsm`), com OpenSSH 8.1
  ou mais novo.
- Acesso à internet só para baixar o Mutagen da release oficial (as wheels do `tsm` vêm no
  pacote).

## Conferir o pacote

O SHA-256 do zip é informado pelo administrador por outro canal (o `SHA256SUMS` de dentro do
pacote só detecta arquivos corrompidos). Antes de extrair:

```powershell
Get-FileHash .\tsm-client-<versão>-<commit>.zip -Algorithm SHA256
```

## Instalar

Extraia o zip e, na pasta extraída:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

`-ExecutionPolicy Bypass` vale só para esse comando: o padrão do Windows (`Restricted`) e o
`RemoteSigned` recusam scripts extraídos de um zip baixado. Nada na política da máquina é
alterado.

O script:

1. confere o pacote, o Python e o Git for Windows (e recusa execução como administrador);
2. cria a venv em `<pasta>\venv` e instala as wheels sem rede, conferindo os hashes;
3. baixa o Mutagen v0.18.1 da release oficial no GitHub e confere os hashes fixados no `tsm`;
4. grava `<pasta>\bin\tsm.exe` e põe `<pasta>\bin` no `PATH` do usuário (terminais já abertos
   precisam ser reabertos);
5. roda `tsm doctor --local`.

Parâmetros: `-InstallDir <pasta>`, `-Python <python.exe>`, `-GitRoot <raiz do Git>`,
`-MutagenBaseUrl <URL>`, `-TsmHome <diretório do tsm>`, `-NoPathUpdate`.

Códigos de saída: 0 ok; 1 falha (download, hash do Mutagen, pip, doctor); 2 pré-requisito
ausente ou parâmetro inválido; 3 recusado (execução elevada, pasta em uso ou de outro programa,
permissões da pasta, pacote alterado).

Depois da instalação, o cadastro do dispositivo:

```powershell
tsm enroll --manager https://<endereço> --invite <código> --ca-file <manager-ca.crt>
```

## Reinstalar ou atualizar

Rode o `install.ps1` do pacote novo. O daemon do Mutagen dos diretórios do `tsm` conhecidos
(`-TsmHome`, `TSM_HOME` e `%LOCALAPPDATA%\tsm`) é parado antes (as sessões ficam gravadas e
voltam com `tsm up`); com outro programa rodando a partir da pasta, a instalação é recusada sem
alterar nada. A venv é reaproveitada se estiver saudável e o Mutagen só é baixado de novo se os
hashes não conferirem.

## Troca do endereço do Manager

Quando o mesmo servidor passa a responder em outro endereço (troca do IPv4, fim do túnel):

```powershell
tsm manager set-url https://<endereço novo>
tsm up
```

O `set-url` só grava a URL nova depois de conferir por ela o TLS (com a CA do cadastro) e o
servidor (login com a chave do dispositivo, que exige o mesmo `server_id`); em seguida
atualiza o endereço SSH de cada vínculo. Sem resposta, com o certificado recusado ou com outro
servidor, nada muda (códigos 5 e 3). As sessões do Mutagen continuam as mesmas, e o `tsm up` as
retoma.

## Depois de uma restauração do Manager

Quando o servidor volta de um backup (na mesma máquina ou em outra, com o mesmo `server_id`),
em cada PC:

```powershell
tsm up
tsm status
```

- A sessão guardada no PC pode não existir no backup: o primeiro comando faz um login novo
  sozinho. O código 6 ("identidade recusada") só aparece com o dispositivo revogado ou o
  usuário bloqueado.
- O backup não leva os workspaces: o `tsm status` mostra o upload parado em
  `halted-on-root-emptied` ("workspace no servidor vazio"). O próximo `tsm publish` recomeça o
  upload a partir da pasta local; sem nada para publicar, `tsm resume --confirm-halted` faz o
  mesmo.
- Com um backup anterior à última publicação, o Manager fica atrás da base do PC: o
  `tsm publish` recusa com `stale_base` e o `tsm pull` explica. Então:

  ```powershell
  tsm pull --accept-older
  tsm publish --all -m "<mensagem>"
  ```

  O `--accept-older` leva a base para a revisão do Manager sem mexer na pasta local; as
  mudanças que só o PC tem voltam com o `tsm publish`. O `tsm pull` precisa das sessões do
  Mutagen, criadas pelo `tsm up`.

Quando os PCs foram usados com outra cópia do Manager no mesmo endereço (uma restauração de
teste) e voltam ao servidor original: `tsm teardown` ainda com a cópia no ar, antes de o
original voltar ao endereço, para as sessões do Mutagen não levarem a ele o estado da cópia;
depois `tsm up`, `tsm pull --accept-older` e `tsm publish`.

## Remover

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\tsm\uninstall.ps1"
```

Remove a pasta da instalação e a entrada do `PATH`. O diretório do `tsm` (chave e config do
dispositivo, `%LOCALAPPDATA%\tsm` ou `TSM_HOME`) é preservado; `-RemoveHome` o apaga também, e
então a chave do dispositivo se perde e o administrador deve revogá-lo.

## Proteção da chave do dispositivo

A chave privada fica em `<diretório do tsm>\ssh\.ssh\id_ed25519`, sem senha, com a ACL só do
usuário aplicada pelo `tsm enroll`. O OpenSSH do Git for Windows não confere a permissão da
chave (vê todo arquivo como `0644`): a ACL é a única barreira. O `tsm doctor` confere que ela
continua só do usuário e, se não, mostra o comando `icacls` que a restringe de novo.

## Mutagen e licença

O pacote não contém o Mutagen. O `install.ps1` baixa os arquivos da release oficial
(`https://github.com/mutagen-io/mutagen/releases/tag/v0.18.1`) e confere o `SHA256SUMS` e o
arquivo pelos hashes fixados no `tsm`. O código do Mutagen é MIT, exceto o diretório `sspl/`
(Server Side Public License v1), incluído nas builds oficiais desde a v0.17 (compressão zstd,
hash xxh128 e observação por fanotify no Linux). Ver `LICENSE` e `sspl/LICENSE` no repositório
do Mutagen.
