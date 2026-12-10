$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

python -m pip install -r requirements-build.txt
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

python -m PyInstaller --noconfirm --clean --onefile --windowed --name MERGEN app.py
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Output "Portable app created at dist\Mergen.exe"
