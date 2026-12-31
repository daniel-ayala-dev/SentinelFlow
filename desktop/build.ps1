# Build a per-user installer bound to this project's existing local deployment.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
$env:CARGO_TARGET_DIR = Join-Path $env:LOCALAPPDATA 'SentinelFlowBuild\target'
if (-not $env:CARGO_BUILD_JOBS) { $env:CARGO_BUILD_JOBS = '6' }
if (-not (Test-Path -LiteralPath '.\node_modules\.bin\tauri.cmd')) {
    npm.cmd ci --no-audit --no-fund
    if ($LASTEXITCODE) { throw 'Tauri CLI installation failed' }
}
npm.cmd run build
if ($LASTEXITCODE) { throw 'Tauri build failed' }
$bundle = Join-Path $env:CARGO_TARGET_DIR 'release\bundle\nsis'
$version = (Get-Content -Raw -LiteralPath 'src-tauri\tauri.conf.json' | ConvertFrom-Json).version
$installer = Join-Path $bundle "SentinelFlow_$($version)_x64-setup.exe"
New-Item -Path 'release' -ItemType Directory -Force | Out-Null
Copy-Item -LiteralPath $installer -Destination 'release\SentinelFlow-Setup.exe' -Force
Get-Item -LiteralPath 'release\SentinelFlow-Setup.exe' | Select-Object FullName,Length
