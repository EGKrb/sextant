# Builds Sextant's native part into build\: sextant-decomp.exe (Ghidra's decompiler as a server) and the sleigh
# specifications of every processor (build\specs). Needs Visual Studio 2022 (C++), CMake 3.20+ and Ninja.
#
#   powershell -ExecutionPolicy Bypass -File build.ps1 [-Jobs n]
param([int] $Jobs = 0)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$vs = @("${env:ProgramFiles}\Microsoft Visual Studio\2022\Community", "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise", "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools") |
    Where-Object { Test-Path "$_\VC\Auxiliary\Build\vcvarsall.bat" } | Select-Object -First 1
if (-not $vs) { throw 'no Visual Studio 2022 with the C++ tools' }
$j = if ($Jobs) { "-j $Jobs" } else { '' }
$script = Join-Path ([IO.Path]::GetTempPath()) 'sextant-build.cmd'
Set-Content -Encoding ascii $script @(
    "@call `"$vs\VC\Auxiliary\Build\vcvarsall.bat`" x64 >nul",
    "@cmake -S `"$root\native`" -B `"$root\build`" -G Ninja -DCMAKE_BUILD_TYPE=Release || exit /b 1",
    "@cmake --build `"$root\build`" $j || exit /b 1")
cmd /c "`"$script`""
$code = $LASTEXITCODE
Remove-Item $script -ErrorAction SilentlyContinue
if ($code -ne 0) { throw 'the build failed' }
"built $root\build\sextant-decomp.exe and $root\build\specs"
