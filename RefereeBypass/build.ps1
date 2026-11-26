<#
.SYNOPSIS
    Builds the standalone, build-agnostic Referee bypass into .\out.

    Outputs:
      RefereeBypass.dll       template DLL (offsets baked in by the builder)
      RefereeInjector.exe     waits for the game + Referee.dll, then injects
      RefereeBypassBuilder.exe stages the DLL, bakes RVAs, writes the always-on launcher

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$out = Join-Path $root 'out'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw 'vswhere.exe not found' }
$vcvars = & $vswhere -latest -products * -find 'VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (-not $vcvars) { throw 'vcvars64.bat not found -- install VS 2022/2026 C++ Build Tools' }

$common = '/nologo /EHsc /O2 /DUNICODE /D_UNICODE /W3'
$cmd = "`"$vcvars`" >nul"
$cmd += " && cd /d `"$root`""
$cmd += " && cl $common /Fe:`"out\RefereeBypassBuilder.exe`" src\RefereeBypassBuilder.cpp /link shlwapi.lib"
$cmd += " && cl $common /Fe:`"out\RefereeInjector.exe`" src\RefereeInjector.cpp /link psapi.lib"
$cmd += " && cl $common /LD /Fe:`"out\RefereeBypass.dll`" src\RefereeBypassDll.cpp /link psapi.lib shlwapi.lib"

cmd /c $cmd
if ($LASTEXITCODE -ne 0) { throw "cl.exe failed with exit code $LASTEXITCODE" }

Get-ChildItem -LiteralPath $out -File | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
Write-Host "BUILD SUCCEEDED -> $out"
