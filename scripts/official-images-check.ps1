<#
.SYNOPSIS
  SecureID Core 1.2.0 — validación con las imágenes OFICIALES de Docker Hub en Docker Desktop (Windows).
.DESCRIPTION
  Ejecuta scripts/official_images_check.py en un proyecto Compose AISLADO (puertos y subred libres).
  No toca otros contenedores, volúmenes ni el compose.yaml del proyecto. Evidencia en .\official-validation-<UTC>\
.EXAMPLE
  PS> cd secureid-core
  PS> powershell -ExecutionPolicy Bypass -File .\scripts\official-images-check.ps1
  PS> powershell -ExecutionPolicy Bypass -File .\scripts\official-images-check.ps1 -Keep
#>
param([switch]$Keep, [switch]$SkipSuite)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Host "[FAIL] Docker CLI no encontrado: instale/inicie Docker Desktop"; exit 1 }
docker info --format "{{.ServerVersion}}" *> $null
if ($LASTEXITCODE -ne 0) { Write-Host "[FAIL] Docker Desktop no responde (¿está iniciado y en modo Linux containers?)"; exit 1 }
$py = $null
foreach ($c in @("py -3", "python", "python3")) {
  $exe, $arg = $c.Split(" ", 2)
  if (Get-Command $exe -ErrorAction SilentlyContinue) {
    $v = & $exe $arg -c "import sys;print(sys.version_info>=(3,10))" 2>$null
    if ($v -eq "True") { $py = $c; break }
  }
}
if (-not $py) { Write-Host "[FAIL] Se necesita Python 3.10+ (https://www.python.org/downloads/ o 'winget install Python.Python.3.13')"; exit 1 }
$args2 = @("scripts/official_images_check.py")
if ($Keep) { $args2 += "--keep" }
if ($SkipSuite) { $args2 += "--skip-suite" }
$exe, $arg = $py.Split(" ", 2)
if ($arg) { & $exe $arg @args2 } else { & $exe @args2 }
exit $LASTEXITCODE
