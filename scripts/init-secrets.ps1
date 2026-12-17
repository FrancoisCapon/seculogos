# Génère les secrets locaux (UTF-8 sans BOM) hors dépôt Git
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$SecretsDir = Join-Path $Root "secrets"
if (-not (Test-Path $SecretsDir)) {
    New-Item -ItemType Directory -Path $SecretsDir | Out-Null
}

function New-RandomSecret {
    param([int]$Bytes = 32)
    $buf = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buf)
    $rng.Dispose()
    return [Convert]::ToBase64String($buf).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}

$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$Files = @{
    "db_admin_password.txt" = (New-RandomSecret -Bytes 24)
    "db_app_password.txt"   = (New-RandomSecret -Bytes 24)
    "jwt_secret.txt"        = (New-RandomSecret -Bytes 32)
}

foreach ($name in $Files.Keys) {
    $target = Join-Path $SecretsDir $name
    if (Test-Path $target) {
        Write-Host "[OK] Existant conservé : secrets/$name"
    } else {
        [System.IO.File]::WriteAllText($target, $Files[$name], $Utf8NoBom)
        Write-Host "[+] Secret généré : secrets/$name"
    }
}
