"""Funções de ``deploy/client/*.ps1`` no Windows PowerShell 5.1: os scripts são carregados com
``.`` (o corpo principal só roda com ``-File``) e cada caso devolve JSON."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")

CLIENT = REPO_ROOT / "deploy" / "client"


def ps(body: str, script: str = "install.ps1") -> object:
    code = ("[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false\n"
            f". '{CLIENT / script}'\n" + body)
    encoded = base64.b64encode(code.encode("utf-16-le")).decode("ascii")
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                        "Bypass", "-EncodedCommand", encoded], capture_output=True, timeout=120,
                       check=False)
    out, err = r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    assert r.returncode == 0, err
    return json.loads(out) if out.strip() else None


def q(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


@pytest.mark.parametrize("name", ["install.ps1", "uninstall.ps1", "tsm-setup.ps1"])
def test_scripts_parse_without_errors(name):
    path = CLIENT / name
    assert path.read_bytes().startswith(b"\xef\xbb\xbf")
    result = ps(f"$t=$null; $e=$null; [void][Management.Automation.Language.Parser]::ParseFile("
                f"{q(str(path))}, [ref]$t, [ref]$e); ConvertTo-Json -Compress @($e | "
                "ForEach-Object { $_.Message })", "tsm-setup.ps1")
    assert result in (None, [])


def test_path_entries():
    result = ps("""
$bin = 'C:\\Users\\x\\AppData\\Local\\Programs\\tsm\\bin'
ConvertTo-Json -Compress @(
  (Add-TsmPathEntry '%USERPROFILE%\\a;C:\\b' $bin),
  (Add-TsmPathEntry 'C:\\b;' $bin),
  (Add-TsmPathEntry '' $bin),
  [string](Add-TsmPathEntry ('C:\\b;' + $bin.ToUpper() + '\\') $bin),
  (Remove-TsmPathEntry ('%USERPROFILE%\\a;;' + $bin + ';C:\\b') $bin),
  (Remove-TsmPathEntry ('C:\\b;' + $bin.ToLower() + '\\') $bin),
  [string](Remove-TsmPathEntry 'C:\\b' $bin),
  [string](Remove-TsmPathEntry '' $bin)
)""")
    bin_ = r"C:\Users\x\AppData\Local\Programs\tsm\bin"
    assert result == [
        rf"%USERPROFILE%\a;C:\b;{bin_}",
        rf"C:\b;{bin_};",                     # ';' final mantido no fim
        bin_,
        "",                                   # já presente (outra caixa, \ final)
        r"%USERPROFILE%\a;;C:\b",             # %...% e entradas vazias preservadas
        r"C:\b",
        "",                                   # ausente: nada a remover
        "",
    ]


@pytest.mark.parametrize("before", [
    r"C:\b;",
    r"C:\b",
    r"%USERPROFILE%\a;;C:\b;",
    r"C:\b;;",
    "",
])
def test_path_round_trip_is_byte_for_byte(before):
    """Instalar e desinstalar devolve o valor bruto anterior, inclusive o ';' final."""
    result = ps(f"""
$bin = 'C:\\Users\\x\\AppData\\Local\\Programs\\tsm\\bin'
$added = Add-TsmPathEntry {q(before)} $bin
ConvertTo-Json -Compress @($added, [string](Remove-TsmPathEntry $added $bin))""")
    assert result[1] == before, result


def test_path_entry_compares_expanded_variables():
    result = ps("ConvertTo-Json -Compress @([string](Add-TsmPathEntry "
                "'%LOCALAPPDATA%\\Programs\\tsm\\bin' ($env:LOCALAPPDATA + "
                "'\\Programs\\tsm\\bin')))")
    assert result == [""]


def test_user_path_in_a_scratch_registry_key():
    key = rf"Software\tsm-tests\{uuid.uuid4()}"
    try:
        result = ps(f"""
$k = {q(key)}
$empty = Get-TsmUserPath $k
Set-TsmUserPath '%USERPROFILE%\\a;C:\\b' $k -NoBroadcast
$one = Get-TsmUserPath $k
Set-TsmUserPath (Add-TsmPathEntry $one.Value 'C:\\tsm\\bin') $k -NoBroadcast
$two = Get-TsmUserPath $k
ConvertTo-Json -Compress @($empty.Value, $empty.Kind, $one.Value, $one.Kind, $two.Value,
                           $two.Kind)""")
        assert result == ["", "ExpandString", r"%USERPROFILE%\a;C:\b", "ExpandString",
                          r"%USERPROFILE%\a;C:\b;C:\tsm\bin", "ExpandString"]
    finally:
        subprocess.run(["reg", "delete", rf"HKCU\{key}", "/f"], capture_output=True, check=False)
        subprocess.run(["reg", "delete", r"HKCU\Software\tsm-tests", "/f"], capture_output=True,
                       check=False)


def test_git_candidates_and_layout(tmp_path):
    good = tmp_path / "Git"
    for rel in ("cmd/git.exe", "usr/bin/ssh.exe", "usr/bin/ssh-keygen.exe"):
        (good / rel).parent.mkdir(parents=True, exist_ok=True)
        (good / rel).write_bytes(b"x")
    partial = tmp_path / "Partial"
    (partial / "cmd").mkdir(parents=True)
    (partial / "cmd" / "git.exe").write_bytes(b"x")
    result = ps(f"""
$c = Get-TsmGitCandidates @({q(str(partial))}, '') `
  'D:\\Tools\\Git\\cmd\\git.exe' 'C:\\Program Files\\Git'
$c2 = Get-TsmGitCandidates @() 'C:\\outro\\bin\\git.exe'
ConvertTo-Json -Compress @(@($c), @($c2), (Test-TsmGitLayout {q(str(good))}),
  (Test-TsmGitLayout {q(str(partial))}), (Test-TsmGitLayout ''),
  [string](Get-TsmOpenSshVersion 'OpenSSH_10.2p1, OpenSSL 3.5.5'),
  [string](Get-TsmOpenSshVersion 'OpenSSH_for_Windows_9.5p1'),
  [string](Get-TsmOpenSshVersion 'nada'))""")
    assert result == [[str(partial), r"D:\Tools\Git", r"C:\Program Files\Git"],
                      [r"C:\Program Files\Git"], True, False, False, "10.2", "9.5", ""]


def test_explicit_git_root_without_the_tools_is_a_usage_error(tmp_path):
    result = ps(f"""
try {{ Select-TsmGitRoot {q(str(tmp_path))}; ConvertTo-Json @('passou') }}
catch {{ ConvertTo-Json -Compress @((Get-TsmErrorCode $_.Exception), $_.Exception.Message) }}""")
    assert result[0] == 2 and "Git for Windows incompleto" in result[1]


@pytest.mark.parametrize(("exe", "version", "bits", "error", "warning"), [
    (r"C:\Python313\python.exe", "3.13.17", 64, None, None),
    (r"C:\Python314\python.exe", "3.14.1", 64, None, "versão não testada"),
    (r"C:\Python312\python.exe", "3.12.9", 64, "é antigo (mínimo 3.13)", None),
    (r"C:\Python313-32\python.exe", "3.13.1", 32, "de 32 bits", None),
    (r"C:\Users\x\AppData\Local\Microsoft\WindowsApps\python.exe", "3.13.1", 64,
     "Microsoft Store", None),
])
def test_python_checks(exe, version, bits, error, warning):
    result = ps(f"""
$probe = ConvertTo-Json -Compress @({q(exe)}, @({version.replace('.', ',')}), {bits})
$i = ConvertFrom-TsmPythonProbe $probe
$r = Test-TsmPythonInfo $i ([version]'3.13') ([version]'3.13')
ConvertTo-Json -Compress @([string]$i.Version, [string]$r.Error, [string]$r.Warning)""")
    assert result[0] == version
    assert (error in result[1]) if error else result[1] == ""
    assert (warning in result[2]) if warning else result[2] == ""
    if error:
        assert "py install 3.13" in result[1]


def test_py_list_versions():
    text = (" -V:3.14 *        C:\\\\P\\\\Python314\\\\python.exe\\n"
            " -V:3.13          C:\\\\P\\\\Python313\\\\python.exe\\n -V:3.9 C:\\\\x\\n"
            " -V:3.13-32 C:\\\\y")
    result = ps(f'ConvertTo-Json -Compress @(Get-TsmPyVersions "{text}")')
    assert result == ["3.14", "3.13", "3.9"]


def _bundle(tmp_path: Path, files: dict[str, bytes]) -> Path:
    d = tmp_path / "bundle"
    for name, data in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(data)
    sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                   for name, data in sorted(files.items()))
    (d / "SHA256SUMS").write_text(sums, "ascii")
    return d


BUNDLE = {"install.ps1": b"i", "uninstall.ps1": b"u", "tsm-setup.ps1": b"s",
          "requirements.txt": b"r", "wheels/tsm_client-0.1.0-py3-none-any.whl": b"w",
          "bundle.json": json.dumps({"version": "0.1.0", "commit": "abc",
                                     "min_python": "3.13", "tested_python": "3.13"}).encode()}


def _read_bundle(d: Path) -> object:
    return ps(f"""
try {{ $b = Read-TsmBundle {q(str(d))}; ConvertTo-Json -Compress @('ok', $b.version, $b.commit) }}
catch {{ ConvertTo-Json -Compress @((Get-TsmErrorCode $_.Exception), $_.Exception.Message) }}""")


def test_bundle_check(tmp_path):
    d = _bundle(tmp_path, BUNDLE)
    assert _read_bundle(d) == ["ok", "0.1.0", "abc"]
    (d / "requirements.txt").write_bytes(b"alterado")
    code, message = _read_bundle(d)
    assert code == 3 and "hash de requirements.txt não confere" in message


@pytest.mark.parametrize(("drop", "message"), [
    ("bundle.json", "bundle.json fora do SHA256SUMS"),
    ("wheels/tsm_client-0.1.0-py3-none-any.whl", "nenhuma wheel"),
])
def test_bundle_incomplete(tmp_path, drop, message):
    files = dict(BUNDLE)
    del files[drop]
    code, text = _read_bundle(_bundle(tmp_path, files))
    assert code == 3 and message in text


def test_bundle_path_escape_is_refused(tmp_path):
    d = _bundle(tmp_path, BUNDLE)
    with (d / "SHA256SUMS").open("a", encoding="ascii") as f:
        f.write(f"{'0' * 64}  ../fora.txt\n")
    code, text = _read_bundle(d)
    assert code == 3 and "caminho inválido" in text


def test_dir_state(tmp_path):
    (tmp_path / "empty").mkdir()
    (tmp_path / "inst").mkdir()
    (tmp_path / "inst" / "install.json").write_text("{}", "utf-8")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "x").write_text("x", "utf-8")
    (tmp_path / "file").write_text("x", "utf-8")
    result = ps("ConvertTo-Json -Compress @(" + ", ".join(
        f"(Get-TsmDirState {q(str(tmp_path / n))})"
        for n in ("absent", "empty", "inst", "other", "file")) + ")")
    assert result == ["absent", "empty", "installed", "foreign", "foreign"]


def test_writable_by_others(tmp_path):
    d = tmp_path / "pasta"
    d.mkdir()
    sid = "$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"
    assert ps(f"ConvertTo-Json -Compress (Get-TsmWritableOthers {q(str(d))} \"{sid}\")") in (
        None, [])
    subprocess.run(["icacls", str(d), "/grant", "*S-1-5-32-545:(OI)(CI)M"], check=True,
                   capture_output=True)
    result = ps(f"ConvertTo-Json -Compress (Get-TsmWritableOthers {q(str(d))} \"{sid}\")")
    result = [result] if isinstance(result, str) else result
    assert len(result) == 1 and ("Usuários" in result[0] or "Users" in result[0])


def test_native_arguments_round_trip():
    args = ["simples", "com espaço", 'aspas "dentro"', "barra\\", "\\\\servidor\\x y\\",
            "", "50% de %PATH%", "ç ã"]
    code = "import sys,json;print(json.dumps(sys.argv[1:]))"
    result = ps(f"""
$extra = @({", ".join(q(a) for a in args)})
$r = Invoke-TsmNative {q(sys.executable)} (@('-I', '-c', {q(code)}) + $extra)
$r.Out""")
    assert result == args


def test_homes_are_unique(tmp_path):
    a = str(tmp_path / "a")
    result = ps(f"ConvertTo-Json -Compress (Get-TsmHomes {q(a)} {q(a + chr(92))} "
                f"{q(str(tmp_path))})")
    assert result == [a, str(tmp_path / "tsm")]


def test_uninstall_home_choice(tmp_path):
    result = ps(f"$env:TSM_HOME = {q(str(tmp_path / 'env'))}; ConvertTo-Json -Compress @("
                f"(Get-TsmHomeToRemove {q(str(tmp_path / 'p'))}), (Get-TsmHomeToRemove ''))",
                "uninstall.ps1")
    assert result == [str(tmp_path / "p"), str(tmp_path / "env")]
