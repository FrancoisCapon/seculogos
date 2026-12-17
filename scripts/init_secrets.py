"""Génère les secrets locaux (UTF-8 sans BOM) hors dépôt Git, compatible Windows/Linux/macOS."""

import os
import secrets

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRETS_DIR = os.path.join(ROOT, "secrets")
os.makedirs(SECRETS_DIR, exist_ok=True)

TARGETS = {
    "db_admin_password.txt": 24,
    "db_app_password.txt": 24,
    "jwt_secret.txt": 32,
}

for filename, nbytes in TARGETS.items():
    path = os.path.join(SECRETS_DIR, filename)
    if os.path.exists(path):
        print(f"[OK] Existant conservé : secrets/{filename}")
    else:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(secrets.token_urlsafe(nbytes))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        print(f"[+] Secret généré : secrets/{filename}")
