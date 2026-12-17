# Sauvegarde logique cohérente de PostgreSQL (jamais de copie à chaud du volume !)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$BackupDir = Join-Path $Root "backups"
if (-not (Test-Path $BackupDir)) {
    New-Item -ItemType Directory -Path $BackupDir | Out-Null
}

$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$OutFile = Join-Path $BackupDir "seculogos-$Timestamp.sql"

Push-Location $Root
try {
    docker compose exec -T postgres pg_dump -U pgadmin -d seculogos --format=plain --no-owner > $OutFile
    Write-Host "[+] Sauvegarde créée : $OutFile"
    Write-Host "    Rappel règle 3-2-1-1-0 : chiffrer et copier vers un support hors site / immuable."
} finally {
    Pop-Location
}
