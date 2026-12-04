<#
.SYNOPSIS
Instala o tsm (Client de terminal do TS Manager) para o usuário atual, sem elevação.

.DESCRIPTION
Uso (na pasta extraída do pacote):
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1

- confere o pacote (SHA256SUMS), o Python (>= 3.13, pelo launcher py) e o Git for Windows
  (git, ssh, ssh-keygen);
- cria (ou reaproveita) a venv em <pasta>\venv e instala as wheels do pacote sem rede, com
  os hashes do requirements.txt;
- baixa o Mutagen fixado da release oficial e confere os hashes (o pacote não o contém);
- grava <pasta>\bin\tsm.exe, uninstall.ps1 e install.json e põe <pasta>\bin no PATH do
  usuário;
- termina com 'tsm doctor --local'.

Reinstalar é seguro: o daemon do Mutagen dos diretórios do tsm conhecidos é parado (as
sessões voltam com 'tsm up'), a venv é reaproveitada se estiver saudável e o Mutagen só é
baixado se os hashes não conferirem.

Códigos de saída: 0 ok; 1 falha (download, hash do Mutagen, pip, doctor); 2 pré-requisito
ausente ou parâmetro inválido; 3 recusado (execução elevada, pasta em uso ou de outro
programa, permissões da pasta, pacote alterado).

.PARAMETER InstallDir
Pasta da instalação (padrão: %LOCALAPPDATA%\Programs\tsm).

.PARAMETER Python
python.exe a usar no lugar do escolhido pelo launcher py.

.PARAMETER GitRoot
Raiz do Git for Windows (padrão: a do registro, a do git do PATH ou C:\Program Files\Git).

.PARAMETER MutagenBaseUrl
Origem dos arquivos da release do Mutagen (padrão: a release oficial no GitHub). A
integridade vem dos hashes fixados no tsm, qualquer que seja a origem.

.PARAMETER TsmHome
Diretório do tsm usado no doctor e cujo daemon é parado (além do TSM_HOME e do padrão).

.PARAMETER NoPathUpdate
Não altera o PATH do usuário.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = '',
    [string]$Python = '',
    [string]$GitRoot = '',
    [string]$MutagenBaseUrl = '',
    [string]$TsmHome = '',
    [switch]$NoPathUpdate
)

. (Join-Path $PSScriptRoot 'tsm-setup.ps1')

$script:MinOpenSsh = [version]'8.1'
$script:ProbeCode = "import sys,struct,json;print(json.dumps([sys.executable," +
    "list(sys.version_info[:3]),struct.calcsize('P')*8]))"

# ------------------------------------------------------------ pacote

function Read-TsmBundle {
    # Confere cada arquivo listado no SHA256SUMS do pacote e devolve o bundle.json.
    param([string]$Directory)
    $sums = Join-Path $Directory 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $sums -PathType Leaf)) {
        throw (New-TsmError $script:TsmExitRefused "pacote incompleto: SHA256SUMS ausente em $Directory")
    }
    $listed = @{}
    foreach ($line in [IO.File]::ReadAllLines($sums)) {
        if (-not $line.Trim()) { continue }
        if ($line -notmatch '^([0-9a-f]{64})  (\S.*)$') {
            throw (New-TsmError $script:TsmExitRefused "SHA256SUMS: linha inválida: $line")
        }
        $hash, $rel = $Matches[1], $Matches[2]
        if ($rel -match '(^|/)\.\.(/|$)' -or $rel.StartsWith('/') -or $rel.Contains('\')) {
            throw (New-TsmError $script:TsmExitRefused "SHA256SUMS: caminho inválido: $rel")
        }
        $path = Join-Path $Directory ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw (New-TsmError $script:TsmExitRefused "pacote incompleto: $rel ausente")
        }
        $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $hash) {
            throw (New-TsmError $script:TsmExitRefused "pacote alterado: hash de $rel não confere")
        }
        $listed[$rel] = $true
    }
    foreach ($rel in @('install.ps1', 'uninstall.ps1', 'tsm-setup.ps1', 'bundle.json',
                       'requirements.txt')) {
        if (-not $listed.ContainsKey($rel)) {
            throw (New-TsmError $script:TsmExitRefused "pacote incompleto: $rel fora do SHA256SUMS")
        }
    }
    if (-not @($listed.Keys | Where-Object { $_ -like 'wheels/*.whl' }).Count) {
        throw (New-TsmError $script:TsmExitRefused 'pacote incompleto: nenhuma wheel')
    }
    $bundle = [IO.File]::ReadAllText((Join-Path $Directory 'bundle.json')) | ConvertFrom-Json
    foreach ($field in @('version', 'commit', 'min_python', 'tested_python')) {
        if (-not ($bundle.PSObject.Properties.Name -contains $field)) {
            throw (New-TsmError $script:TsmExitRefused "bundle.json sem $field")
        }
    }
    return $bundle
}

# ------------------------------------------------------------ Python

function ConvertFrom-TsmPythonProbe {
    # Saída da sonda (JSON [executável, [maior, menor, micro], bits]) em objeto.
    param([string]$Text)
    $data = $Text.Trim() | ConvertFrom-Json
    return [pscustomobject]@{
        Executable = [string]$data[0]
        Version = [version]("{0}.{1}.{2}" -f $data[1][0], $data[1][1], $data[1][2])
        Bits = [int]$data[2]
    }
}

function Test-TsmPythonInfo {
    # Erro (texto) ou $null, e aviso (texto) ou $null, para um Python sondado.
    param($Info, [version]$Minimum, [version]$Tested)
    $instruction = "instale o Python $($Tested.Major).$($Tested.Minor) de 64 bits " +
        "('py install $($Tested.Major).$($Tested.Minor)' ou o instalador do python.org) ou " +
        "indique um python.exe com -Python"
    if ($Info.Executable -match '\\WindowsApps\\') {
        return [pscustomobject]@{ Error = ("Python da Microsoft Store não é suportado " +
            "($($Info.Executable)): a Store redireciona as gravações em %LOCALAPPDATA%; " +
            $instruction); Warning = $null }
    }
    if ($Info.Bits -ne 64) {
        return [pscustomobject]@{ Error = "Python de $($Info.Bits) bits ($($Info.Executable)); $instruction"
            Warning = $null }
    }
    $mm = [version]("{0}.{1}" -f $Info.Version.Major, $Info.Version.Minor)
    if ($mm -lt [version]("{0}.{1}" -f $Minimum.Major, $Minimum.Minor)) {
        return [pscustomobject]@{ Error = ("Python $($Info.Version) é antigo (mínimo " +
            "$($Minimum.Major).$($Minimum.Minor)); $instruction"); Warning = $null }
    }
    if ($mm -gt [version]("{0}.{1}" -f $Tested.Major, $Tested.Minor)) {
        return [pscustomobject]@{ Error = $null; Warning = ("Python $($Info.Version): versão " +
            "não testada (o tsm foi testado com $($Tested.Major).$($Tested.Minor))") }
    }
    return [pscustomobject]@{ Error = $null; Warning = $null }
}

function Get-TsmPyVersions {
    # Versões (maior.menor) listadas pelo launcher py, da mais nova para a mais antiga.
    param([string]$Text)
    $found = @{}
    foreach ($m in [regex]::Matches($Text, '-V:(\d+)\.(\d+)')) {
        $found["$($m.Groups[1].Value).$($m.Groups[2].Value)"] = $true
    }
    return @($found.Keys | Sort-Object { [version]$_ } -Descending)
}

function Invoke-TsmPythonProbe {
    param([string]$FilePath, [string[]]$Prefix = @())
    $r = Invoke-TsmNative $FilePath (@($Prefix) + @('-I', '-c', $script:ProbeCode)) @{} 60
    if ($r.Code -ne 0) { return $null }
    try { return ConvertFrom-TsmPythonProbe $r.Out } catch { return $null }
}

function Select-TsmPython {
    param([string]$Explicit, [version]$Minimum, [version]$Tested)
    if ($Explicit) {
        if (-not (Test-Path -LiteralPath $Explicit -PathType Leaf)) {
            throw (New-TsmError $script:TsmExitUsage "Python não encontrado: $Explicit")
        }
        $info = Invoke-TsmPythonProbe $Explicit
        if ($null -eq $info) {
            throw (New-TsmError $script:TsmExitUsage "$Explicit não executou a sonda do Python")
        }
        return $info
    }
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($null -eq $py) {
        throw (New-TsmError $script:TsmExitUsage ("launcher 'py' não encontrado: instale o Python " +
            "$($Tested.Major).$($Tested.Minor) de 64 bits pelo python.org (com o launcher) ou " +
            "indique um python.exe com -Python"))
    }
    $info = Invoke-TsmPythonProbe $py.Source @("-$($Tested.Major).$($Tested.Minor)")
    if ($null -ne $info) { return $info }
    $list = Invoke-TsmNative $py.Source @('--list-paths') @{} 60
    foreach ($v in (Get-TsmPyVersions ($list.Out + "`n" + $list.Err))) {
        if ([version]$v -lt [version]("{0}.{1}" -f $Minimum.Major, $Minimum.Minor)) { continue }
        $info = Invoke-TsmPythonProbe $py.Source @("-$v")
        if ($null -ne $info) { return $info }
    }
    throw (New-TsmError $script:TsmExitUsage ("nenhum Python $($Minimum.Major).$($Minimum.Minor) " +
        "ou mais novo no launcher py: instale o Python $($Tested.Major).$($Tested.Minor) de 64 " +
        "bits ('py install $($Tested.Major).$($Tested.Minor)' ou o instalador do python.org)"))
}

# ------------------------------------------------------------ Git for Windows

function Test-TsmGitLayout {
    param([string]$Root)
    if (-not $Root) { return $false }
    foreach ($rel in @('cmd\git.exe', 'usr\bin\ssh.exe', 'usr\bin\ssh-keygen.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $Root $rel) -PathType Leaf)) { return $false }
    }
    return $true
}

function Get-TsmGitCandidates {
    # Raízes possíveis do Git for Windows, em ordem: registro (máquina e usuário), git do
    # PATH (<raiz>\cmd\git.exe) e o caminho padrão.
    param([string[]]$RegistryRoots = @(), [string]$PathGit = '',
          [string]$Default = 'C:\Program Files\Git')
    $out = @($RegistryRoots | Where-Object { $_ })
    if ($PathGit -and $PathGit -match '^(.*)\\cmd\\git\.exe$') { $out += $Matches[1] }
    $out += $Default
    return ,$out
}

function Get-TsmGitRegistryRoots {
    $roots = @()
    foreach ($hive in @('HKLM:\SOFTWARE\GitForWindows', 'HKCU:\SOFTWARE\GitForWindows')) {
        $item = Get-ItemProperty -LiteralPath $hive -ErrorAction SilentlyContinue
        if ($null -ne $item -and $item.PSObject.Properties.Name -contains 'InstallPath') {
            $roots += [string]$item.InstallPath
        }
    }
    return ,$roots
}

function Get-TsmOpenSshVersion {
    param([string]$Text)
    if ($Text -match 'OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)') {
        return [version]("{0}.{1}" -f $Matches[1], $Matches[2])
    }
    return $null
}

function Select-TsmGitRoot {
    param([string]$Explicit)
    $instruction = 'instale o Git for Windows (https://gitforwindows.org) ou indique a raiz com -GitRoot'
    if ($Explicit) {
        if (-not (Test-TsmGitLayout $Explicit)) {
            throw (New-TsmError $script:TsmExitUsage ("Git for Windows incompleto em ${Explicit}: " +
                "faltam cmd\git.exe, usr\bin\ssh.exe ou usr\bin\ssh-keygen.exe"))
        }
        $root = $Explicit
    } else {
        $pathGit = Get-Command git.exe -ErrorAction SilentlyContinue
        $cands = Get-TsmGitCandidates (Get-TsmGitRegistryRoots) $(if ($pathGit) { $pathGit.Source } else { '' })
        $root = $cands | Where-Object { Test-TsmGitLayout $_ } | Select-Object -First 1
        if (-not $root) {
            throw (New-TsmError $script:TsmExitUsage "Git for Windows não encontrado; $instruction")
        }
    }
    $root = [IO.Path]::GetFullPath($root).TrimEnd('\')
    $ssh = Invoke-TsmNative (Join-Path $root 'usr\bin\ssh.exe') @('-V') @{} 30
    $text = ($ssh.Err + $ssh.Out).Trim()
    $version = Get-TsmOpenSshVersion $text
    if ($null -eq $version -or $version -lt $script:MinOpenSsh) {
        throw (New-TsmError $script:TsmExitUsage ("OpenSSH do Git for Windows antigo ou ilegível " +
            "($text): é preciso $script:MinOpenSsh ou mais novo (ssh-keygen -Y sign); atualize o Git for Windows"))
    }
    return [pscustomobject]@{ Root = $root; OpenSsh = $text }
}

# ------------------------------------------------------------ pasta

function Get-TsmWritableOthers {
    # Quem, além do usuário, do SYSTEM e dos Administradores, pode escrever na pasta.
    param([string]$Directory, [string]$UserSid)
    # usuário, SYSTEM, Administradores, CREATOR OWNER e OWNER RIGHTS (os dois últimos
    # valem para o dono, que é o próprio usuário)
    $allowed = @($UserSid, 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-3-4')
    $mask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor `
        0x80000 -bor 0x40000000 -bor 0x10000000
    $out = @()
    foreach ($rule in (Get-Acl -LiteralPath $Directory).Access) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if (([int64]$rule.FileSystemRights -band $mask) -eq 0) { continue }
        try {
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch { $sid = [string]$rule.IdentityReference }
        if ($allowed -notcontains $sid) { $out += [string]$rule.IdentityReference }
    }
    return ,$out
}

function Get-TsmDirState {
    # absent | empty | installed | foreign
    param([string]$Directory)
    if (-not (Test-Path -LiteralPath $Directory)) { return 'absent' }
    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) { return 'foreign' }
    if (Test-Path -LiteralPath (Join-Path $Directory 'install.json') -PathType Leaf) { return 'installed' }
    if (@(Get-ChildItem -LiteralPath $Directory -Force).Count -eq 0) { return 'empty' }
    return 'foreign'
}

# ------------------------------------------------------------ venv

function Test-TsmVenvReusable {
    param([string]$Venv, [string]$PythonExe)
    $exe = Join-Path $Venv 'Scripts\python.exe'
    $cfg = Join-Path $Venv 'pyvenv.cfg'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or
        -not (Test-Path -LiteralPath $cfg -PathType Leaf)) { return $false }
    $homeLine = [IO.File]::ReadAllLines($cfg) | Where-Object { $_ -match '^\s*home\s*=' } |
        Select-Object -First 1
    if (-not $homeLine) { return $false }
    $venvHome = ($homeLine -replace '^\s*home\s*=\s*', '').Trim().TrimEnd('\')
    $pyHome = (Split-Path -Parent $PythonExe).TrimEnd('\')
    if ($venvHome -ine $pyHome) { return $false }
    return (Invoke-TsmNative $exe @('-I', '-c', 'import sys') @{} 60).Code -eq 0
}

function Invoke-TsmStep {
    # (os Pythons rodam com -I -X utf8: o -I ignora o PYTHONIOENCODING)
    # Executa e mostra a saída; código diferente de 0 vira erro com o código dado.
    param([string]$What, [string]$FilePath, [string[]]$Arguments, [int]$Code = 1)
    $r = Invoke-TsmNative $FilePath $Arguments
    $text = ($r.Out + $r.Err).TrimEnd()
    if ($text) { Write-TsmLine $text }
    if ($r.Code -ne 0) { throw (New-TsmError $Code "$What falhou (código $($r.Code))") }
}

# ------------------------------------------------------------ principal

function Invoke-TsmInstall {
    $started = [DateTime]::UtcNow
    Initialize-TsmOutput
    $dir = $(if ($InstallDir) { $InstallDir } else { Get-TsmDefaultInstallDir })
    $dir = [IO.Path]::GetFullPath($dir).TrimEnd('\')
    $here = $PSScriptRoot

    if (Test-TsmElevated) {
        throw (New-TsmError $script:TsmExitRefused ("execução elevada (administrador) recusada: " +
            "a instalação é do usuário; abra o PowerShell sem 'Executar como administrador'"))
    }
    $bundle = Read-TsmBundle $here
    Write-TsmLine "pacote: tsm $($bundle.version) (commit $($bundle.commit)), conferido"

    $minimum = [version]$bundle.min_python
    $tested = [version]$bundle.tested_python
    $py = Select-TsmPython $Python $minimum $tested
    $check = Test-TsmPythonInfo $py $minimum $tested
    if ($check.Error) { throw (New-TsmError $script:TsmExitUsage $check.Error) }
    Write-TsmLine "python: $($py.Version) ($($py.Executable))"
    if ($check.Warning) { Write-TsmWarning $check.Warning }

    $git = Select-TsmGitRoot $GitRoot
    Write-TsmLine "git: $($git.Root) ($($git.OpenSsh))"

    $state = Get-TsmDirState $dir
    if ($state -eq 'foreign') {
        throw (New-TsmError $script:TsmExitRefused ("$dir existe e não é uma instalação do tsm " +
            "(sem install.json): escolha outra pasta com -InstallDir"))
    }
    $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $created = $state -eq 'absent'
    if ($created) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    # instalação nova que falha: a pasta criada (ou o conteúdo da pasta vazia) é removida
    $script:TsmCleanup = $(if ($state -ne 'installed') {
        [pscustomobject]@{ Dir = $dir; Created = $created } } else { $null })
    $others = Get-TsmWritableOthers $dir $userSid
    if ($others.Count -gt 0) {
        throw (New-TsmError $script:TsmExitRefused ("outros usuários podem escrever em $dir " +
            "($($others -join ', ')) e trocar os executáveis do tsm: escolha uma pasta só sua"))
    }

    $homes = Get-TsmHomes $TsmHome
    $stopped = Stop-TsmDaemons $dir $homes
    if ($stopped -gt 0) { Write-TsmLine "daemon do Mutagen parado ($stopped processo(s))" }
    Assert-TsmNothingRunning $dir

    $venv = Join-Path $dir 'venv'
    $venvPy = Join-Path $venv 'Scripts\python.exe'
    if (Test-TsmVenvReusable $venv $py.Executable) {
        Write-TsmLine "venv: reaproveitada ($venv)"
    } else {
        if (Test-Path -LiteralPath $venv) { Remove-Item -LiteralPath $venv -Recurse -Force }
        Invoke-TsmStep 'criação da venv' $py.Executable @('-I', '-m', 'venv', $venv)
        Write-TsmLine "venv: criada ($venv)"
    }
    Invoke-TsmStep 'pip install' $venvPy @('-I', '-X', 'utf8', '-m', 'pip', 'install', '--no-index',
        '--find-links', (Join-Path $here 'wheels'), '--require-hashes', '-r',
        (Join-Path $here 'requirements.txt'), '--force-reinstall', '--no-input',
        '--disable-pip-version-check', '--no-warn-script-location', '-q')
    Write-TsmLine 'wheels: instaladas sem rede (hashes do requirements.txt conferidos)'

    $fetchArgs = @('-I', '-X', 'utf8', '-m', 'tsm_client.adapters.mutagen.fetch', '--tools-dir', $dir)
    if ($MutagenBaseUrl) { $fetchArgs += @('--base-url', $MutagenBaseUrl) }
    Write-TsmLine 'mutagen: conferindo (download de ~100 MB se ainda não estiver instalado)'
    Invoke-TsmStep 'download do Mutagen' $venvPy $fetchArgs

    $bin = Join-Path $dir 'bin'
    [void](New-Item -ItemType Directory -Path $bin -Force)
    Copy-Item -LiteralPath (Join-Path $venv 'Scripts\tsm.exe') -Destination (Join-Path $bin 'tsm.exe') -Force
    foreach ($f in @('uninstall.ps1', 'tsm-setup.ps1')) {
        Copy-Item -LiteralPath (Join-Path $here $f) -Destination (Join-Path $dir $f) -Force
    }
    Invoke-TsmStep 'registro da instalação' $venvPy @('-I', '-X', 'utf8', '-m', 'tsm_client.install', 'record',
        '--root', $dir, '--python', $py.Executable, '--python-version', [string]$py.Version,
        '--git-root', $git.Root, '--version', [string]$bundle.version,
        '--commit', [string]$bundle.commit)
    $script:TsmCleanup = $null

    if ($NoPathUpdate) {
        Write-TsmLine "PATH: não alterado (-NoPathUpdate); o comando é $bin\tsm.exe"
    } else {
        $current = Get-TsmUserPath
        $new = Add-TsmPathEntry $current.Value $bin
        if ($null -eq $new) {
            Write-TsmLine "PATH: $bin já está no PATH do usuário"
        } else {
            Set-TsmUserPath $new
            Write-TsmLine "PATH: $bin acrescentado ao PATH do usuário (reabra os terminais abertos)"
        }
    }

    $doctorArgs = @('doctor', '--local')
    if ($TsmHome) { $doctorArgs = @('--home', $TsmHome) + $doctorArgs }
    $doctor = Invoke-TsmNative (Join-Path $bin 'tsm.exe') $doctorArgs
    Write-TsmLine ($doctor.Out + $doctor.Err).TrimEnd()
    $elapsed = [math]::Round(([DateTime]::UtcNow - $started).TotalSeconds, 1)
    if ($doctor.Code -ne 0) {
        throw (New-TsmError $script:TsmExitFailure ("instalado em $dir, mas o 'tsm doctor --local' " +
            "encontrou problemas (linhas ERRO acima)"))
    }
    Write-TsmLine "instalado em $dir em $elapsed s"
    if ($doctor.Out -match 'dispositivo: não cadastrado') {
        Write-TsmLine ("próximo passo: tsm enroll --manager https://<endereço> --invite <código> " +
            "--ca-file <manager-ca.crt>")
    } elseif ($stopped -gt 0) {
        Write-TsmLine "próximo passo: tsm up (retoma as sessões do Mutagen)"
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $script:TsmCleanup = $null
    try {
        Invoke-TsmInstall
        exit $script:TsmExitOk
    } catch {
        $code = Get-TsmErrorCode $_.Exception
        [Console]::Error.WriteLine("install.ps1: $($_.Exception.Message)")
        $c = $script:TsmCleanup
        if ($c -and (Test-Path -LiteralPath $c.Dir) -and @(Get-TsmProcessesUnder $c.Dir).Count -eq 0) {
            if ($c.Created) {
                Remove-Item -LiteralPath $c.Dir -Recurse -Force -ErrorAction SilentlyContinue
            } else {
                Get-ChildItem -LiteralPath $c.Dir -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            }
            [Console]::Error.WriteLine("install.ps1: instalação incompleta removida ($($c.Dir))")
        }
        exit $code
    }
}
