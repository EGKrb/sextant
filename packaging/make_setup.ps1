# Builds dist\sextant-<version>-setup.exe: the decompiler (build.ps1 first), PyInstaller, then NSIS.
#   pwsh -File packaging\make_setup.ps1 [-Makensis path\to\makensis.exe]
param([string] $Makensis = "")
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
if (-not (Test-Path "$root\build\sextant-decomp.exe")) { throw 'build.ps1 first' }
$py = if (Test-Path "$root\.venv\Scripts\python.exe") { "$root\.venv\Scripts\python.exe" } else { 'python' }
$version = & $py packaging\make_version.py
& $py -m PyInstaller packaging\sextant.spec --noconfirm --clean --distpath dist\pyinstaller --workpath build\pyinstaller
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }
Copy-Item LICENSE, README.md, README.fr.md dist\pyinstaller\Sextant\
New-Item -ItemType Directory -Force dist\pyinstaller\Sextant\third_party\ghidra | Out-Null
Copy-Item third_party\ghidra\LICENSE, third_party\ghidra\NOTICE dist\pyinstaller\Sextant\third_party\ghidra\
# the same programs without installing: a zip whose root folder is Sextant\ (Fathom ships it)
$portable = "$root\dist\sextant-$version-portable.zip"
Remove-Item $portable -ErrorAction SilentlyContinue
& "$env:SystemRoot\System32\tar.exe" -a -c -f $portable -C dist\pyinstaller Sextant
if ($LASTEXITCODE -ne 0) { throw 'the portable archive failed' }
if (-not $Makensis) {
    $Makensis = @("$env:USERPROFILE\scoop\apps\nsis\current\makensis.exe", "${env:ProgramFiles(x86)}\NSIS\makensis.exe",
                  "$env:ProgramFiles\NSIS\makensis.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Makensis) { $Makensis = 'makensis' }
}
$out = "$root\dist\sextant-$version-setup.exe"
& $Makensis /V2 /INPUTCHARSET UTF8 "/DVERSION=$version" "/DSOURCE=$root\dist\pyinstaller\Sextant" "/DOUTFILE=$out" `
    "/DICON=$root\sextant\data\sextant.ico" "/DLICENSE=$root\LICENSE" packaging\sextant.nsi
if ($LASTEXITCODE -ne 0) { throw 'makensis failed' }
"built $out"
