# Funções comuns de install.ps1 e uninstall.ps1 (Windows PowerShell 5.1, sem elevação).
# Carregado pelos dois scripts com ". (Join-Path $PSScriptRoot 'tsm-setup.ps1')"; também é
# copiado para a pasta da instalação, junto com o uninstall.ps1.

Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'

$script:TsmExitOk = 0
$script:TsmExitFailure = 1
$script:TsmExitUsage = 2
$script:TsmExitRefused = 3

function New-TsmError {
    param([int]$Code, [string]$Message)
    $e = New-Object System.Exception $Message
    $e.Data['tsm.code'] = $Code
    return $e
}

function Get-TsmErrorCode {
    param($Exception)
    if ($null -ne $Exception -and $Exception.Data.Contains('tsm.code')) {
        return [int]$Exception.Data['tsm.code']
    }
    return $script:TsmExitFailure
}

function Write-TsmLine {
    param([string]$Text)
    [Console]::Out.WriteLine($Text)
}

function Write-TsmWarning {
    param([string]$Text)
    [Console]::Out.WriteLine("aviso: $Text")
}

function Initialize-TsmOutput {
    # Saída redirecionada (teste, log): UTF-8 nos dois sentidos. No console, nada muda: a
    # página de código do console continuaria trocada depois do script.
    if ([Console]::IsOutputRedirected) {
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
        $env:PYTHONIOENCODING = 'utf-8'
    }
}

function ConvertTo-TsmArgument {
    # Uma linha de comando do Windows (regras do CommandLineToArgvW).
    param([string]$Value)
    if ($Value -ne '' -and $Value -notmatch '[\s"]') { return $Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $slashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') { $slashes++; continue }
        if ($ch -eq '"') {
            [void]$sb.Append('\' * ($slashes * 2 + 1)); [void]$sb.Append('"')
        } else {
            [void]$sb.Append('\' * $slashes); [void]$sb.Append($ch)
        }
        $slashes = 0
    }
    [void]$sb.Append('\' * ($slashes * 2))
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-TsmNative {
    # Executa sem shell, com a saída e o erro capturados (no 5.1, o stderr de um programa
    # vira erro do PowerShell quando a saída do próprio PowerShell está redirecionada).
    param([string]$FilePath, [string[]]$Arguments = @(), [hashtable]$Environment = @{},
          [int]$TimeoutSeconds = 600)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (@($Arguments | ForEach-Object { ConvertTo-TsmArgument $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.CreateNoWindow = $true
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $psi.StandardOutputEncoding = $utf8
    $psi.StandardErrorEncoding = $utf8
    $psi.EnvironmentVariables['PYTHONIOENCODING'] = 'utf-8'
    foreach ($k in $Environment.Keys) { $psi.EnvironmentVariables[$k] = [string]$Environment[$k] }
    try {
        $p = [System.Diagnostics.Process]::Start($psi)
    } catch {
        return [pscustomobject]@{ Code = -1; Out = ''; Err = $_.Exception.Message }
    }
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ Code = -2; Out = $out.Result; Err = "tempo esgotado: $FilePath" }
    }
    $p.WaitForExit()
    return [pscustomobject]@{ Code = $p.ExitCode; Out = $out.Result; Err = $err.Result }
}

function Get-TsmDefaultInstallDir {
    return (Join-Path $env:LOCALAPPDATA 'Programs\tsm')
}

function Get-TsmHomes {
    # Diretórios do tsm conhecidos: o pedido, o do TSM_HOME e o padrão (%LOCALAPPDATA%\tsm).
    param([string]$TsmHome = '', [string]$EnvHome = $env:TSM_HOME,
          [string]$LocalAppData = $env:LOCALAPPDATA)
    $all = @($TsmHome, $EnvHome, (Join-Path $LocalAppData 'tsm')) | Where-Object { $_ }
    $seen = @{}
    $out = @()
    foreach ($h in $all) {
        $key = [IO.Path]::GetFullPath($h).TrimEnd('\').ToLowerInvariant()
        if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; $out += [IO.Path]::GetFullPath($h) }
    }
    return ,$out
}

function Get-TsmMutagenExe {
    param([string]$InstallDir)
    return (Join-Path $InstallDir 'mutagen\v0.18.1\windows_amd64\mutagen.exe')
}

function Get-TsmProcessesUnder {
    # Processos rodando a partir de um executável dentro da pasta.
    param([string]$Directory)
    $prefix = [IO.Path]::GetFullPath($Directory).TrimEnd('\') + '\'
    return @(Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -and $_.ExecutablePath.StartsWith($prefix,
            [StringComparison]::OrdinalIgnoreCase) })
}

function Stop-TsmDaemons {
    # Para o daemon do Mutagen de cada <home> conhecido, pelo mutagen.exe da instalação. As
    # sessões ficam gravadas e voltam no próximo 'tsm up'. Devolve quantos estavam rodando.
    param([string]$InstallDir, [string[]]$Homes)
    $mutagen = Get-TsmMutagenExe $InstallDir
    if (-not (Test-Path -LiteralPath $mutagen -PathType Leaf)) { return 0 }
    $before = @(Get-TsmProcessesUnder $InstallDir | Where-Object { $_.Name -eq 'mutagen.exe' }).Count
    foreach ($h in $Homes) {
        $data = Join-Path $h 'mutagen-data'
        if (-not (Test-Path -LiteralPath $data -PathType Container)) { continue }
        $vars = @{ MUTAGEN_DATA_DIRECTORY = $data; MUTAGEN_DISABLE_AUTOSTART = '1' }
        [void](Invoke-TsmNative $mutagen @('daemon', 'stop') $vars 60)
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $after = @(Get-TsmProcessesUnder $InstallDir | Where-Object { $_.Name -eq 'mutagen.exe' })
        if ($after.Count -eq 0) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    return $before
}

function Assert-TsmNothingRunning {
    param([string]$InstallDir)
    $running = @(Get-TsmProcessesUnder $InstallDir)
    if ($running.Count -gt 0) {
        $list = ($running | ForEach-Object { "$($_.ProcessId) $($_.ExecutablePath)" }) -join '; '
        throw (New-TsmError $script:TsmExitRefused ("processos rodando a partir de $InstallDir " +
            "(feche-os e repita; o daemon do Mutagen de outro diretório do tsm é parado " +
            "repetindo com -TsmHome <dir>): $list"))
    }
}

function Test-TsmElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ------------------------------------------------------------ PATH do usuário

function Test-TsmSamePathEntry {
    param([string]$A, [string]$B)
    $norm = {
        param($x)
        [Environment]::ExpandEnvironmentVariables($x.Trim().Trim('"')).TrimEnd('\').ToLowerInvariant()
    }
    return (& $norm $A) -eq (& $norm $B)
}

function Add-TsmPathEntry {
    # Novo valor bruto do PATH com a entrada no fim, ou $null se ela já estiver lá. Entradas
    # %...% e o resto do texto ficam como estão; um ';' final continua no fim, para que a
    # remoção devolva exatamente o valor anterior.
    param([string]$Current, [string]$Entry)
    foreach ($part in ($Current -split ';')) {
        if ($part.Trim() -and (Test-TsmSamePathEntry $part $Entry)) { return $null }
    }
    if ([string]::IsNullOrEmpty($Current)) { return $Entry }
    if ($Current.EndsWith(';')) { return $Current + $Entry + ';' }
    return "$Current;$Entry"
}

function Remove-TsmPathEntry {
    # Novo valor bruto sem a entrada, ou $null se ela não estiver lá.
    param([string]$Current, [string]$Entry)
    if ([string]::IsNullOrEmpty($Current)) { return $null }
    $parts = $Current -split ';'
    $kept = @($parts | Where-Object { -not ($_.Trim() -and (Test-TsmSamePathEntry $_ $Entry)) })
    if ($kept.Count -eq $parts.Count) { return $null }
    return ($kept -join ';')
}

function Get-TsmUserPath {
    # Valor bruto (sem expandir) e tipo do Path do usuário.
    param([string]$KeyPath = 'Environment')
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($KeyPath, $false)
    if ($null -eq $key) { return [pscustomobject]@{ Value = ''; Kind = 'ExpandString' } }
    try {
        if ($key.GetValueNames() -notcontains 'Path') {
            return [pscustomobject]@{ Value = ''; Kind = 'ExpandString' }
        }
        $value = $key.GetValue('Path', '',
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        return [pscustomobject]@{ Value = [string]$value; Kind = [string]$key.GetValueKind('Path') }
    } finally { $key.Close() }
}

function Set-TsmUserPath {
    # Grava o Path do usuário como REG_EXPAND_SZ e avisa os outros processos (Explorer).
    param([string]$Value, [string]$KeyPath = 'Environment', [switch]$NoBroadcast)
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($KeyPath)
    try {
        $key.SetValue('Path', $Value, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally { $key.Close() }
    if (-not $NoBroadcast) { Send-TsmSettingChange }
}

function Send-TsmSettingChange {
    if (-not ('TsmNative' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TsmNative {
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam,
        string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
}
'@
    }
    $result = [UIntPtr]::Zero
    # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG, 5 s
    [void][TsmNative]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment',
        2, 5000, [ref]$result)
}
