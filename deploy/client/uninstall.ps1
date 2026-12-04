<#
.SYNOPSIS
Remove a instalação do tsm feita pelo install.ps1.

.DESCRIPTION
Uso:
    powershell -NoProfile -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\tsm\uninstall.ps1"

- para o daemon do Mutagen dos diretórios do tsm conhecidos e recusa se algum programa
  ainda rodar a partir da pasta;
- remove a pasta da instalação (só uma pasta com install.json) e a entrada <pasta>\bin do
  PATH do usuário;
- preserva o diretório do tsm (chave e config do dispositivo), salvo com -RemoveHome.

Códigos de saída: 0 ok (inclusive sem instalação); 1 falha; 2 parâmetro inválido;
3 recusado (pasta em uso ou de outro programa, diretório do tsm sem a marca .tsm-home).

.PARAMETER InstallDir
Pasta da instalação (padrão: %LOCALAPPDATA%\Programs\tsm).

.PARAMETER TsmHome
Diretório do tsm (padrão: TSM_HOME ou %LOCALAPPDATA%\tsm); seu daemon é parado e, com
-RemoveHome, ele é apagado.

.PARAMETER RemoveHome
Apaga também o diretório do tsm: a chave do dispositivo se perde, e o administrador deve
revogar o dispositivo.

.PARAMETER NoPathUpdate
Não altera o PATH do usuário.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = '',
    [string]$TsmHome = '',
    [switch]$RemoveHome,
    [switch]$NoPathUpdate
)

. (Join-Path $PSScriptRoot 'tsm-setup.ps1')

function Get-TsmHomeToRemove {
    param([string]$TsmHome)
    if ($TsmHome) { return [IO.Path]::GetFullPath($TsmHome) }
    if ($env:TSM_HOME) { return [IO.Path]::GetFullPath($env:TSM_HOME) }
    return (Join-Path $env:LOCALAPPDATA 'tsm')
}

function Invoke-TsmUninstall {
    Initialize-TsmOutput
    # fora da pasta: o diretório atual de um processo impede a remoção
    Set-Location -LiteralPath ([IO.Path]::GetTempPath())
    $dir = $(if ($InstallDir) { $InstallDir } else { Get-TsmDefaultInstallDir })
    $dir = [IO.Path]::GetFullPath($dir).TrimEnd('\')
    $bin = Join-Path $dir 'bin'

    $homeDir = $null
    if ($RemoveHome) {
        $homeDir = Get-TsmHomeToRemove $TsmHome
        if ((Test-Path -LiteralPath $homeDir) -and
            -not (Test-Path -LiteralPath (Join-Path $homeDir '.tsm-home') -PathType Leaf)) {
            throw (New-TsmError $script:TsmExitRefused ("$homeDir não tem a marca .tsm-home de um " +
                "diretório do tsm: nada foi removido"))
        }
    }

    $installed = Test-Path -LiteralPath $dir
    if ($installed -and -not (Test-Path -LiteralPath (Join-Path $dir 'install.json') -PathType Leaf)) {
        throw (New-TsmError $script:TsmExitRefused ("$dir não é uma instalação do tsm (sem " +
            "install.json): nada foi removido"))
    }
    if ($installed) {
        $stopped = Stop-TsmDaemons $dir (Get-TsmHomes $TsmHome)
        if ($stopped -gt 0) { Write-TsmLine "daemon do Mutagen parado ($stopped processo(s))" }
        Assert-TsmNothingRunning $dir
        try {
            Remove-Item -LiteralPath $dir -Recurse -Force
        } catch {
            throw (New-TsmError $script:TsmExitFailure ("não foi possível remover $dir " +
                "($($_.Exception.Message)); feche os programas que usam a pasta e repita"))
        }
        Write-TsmLine "removido: $dir"
    } else {
        Write-TsmLine "nada instalado em $dir"
    }

    if (-not $NoPathUpdate) {
        $current = Get-TsmUserPath
        $new = Remove-TsmPathEntry $current.Value $bin
        if ($null -ne $new) {
            Set-TsmUserPath $new
            Write-TsmLine "PATH: $bin removido do PATH do usuário"
        }
    }

    if ($RemoveHome) {
        if (Test-Path -LiteralPath $homeDir) {
            Remove-Item -LiteralPath $homeDir -Recurse -Force
            Write-TsmLine ("removido: $homeDir (a chave deste dispositivo se perdeu; peça ao " +
                "administrador para revogar o dispositivo)")
        }
    } else {
        Write-TsmLine "preservado: diretório do tsm (chave e config do dispositivo); apague com -RemoveHome"
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-TsmUninstall
        exit $script:TsmExitOk
    } catch {
        [Console]::Error.WriteLine("uninstall.ps1: $($_.Exception.Message)")
        exit (Get-TsmErrorCode $_.Exception)
    }
}
