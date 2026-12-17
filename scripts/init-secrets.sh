#!/usr/bin/env sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
SECRETS_DIR="$ROOT_DIR/secrets"
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

gen_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 "$1" | tr '+/' '-_' | tr -d '=\n'
    else
        python3 -c "import secrets; print(secrets.token_urlsafe($1), end='')"
    fi
}

for pair in "db_admin_password.txt:24" "db_app_password.txt:24" "jwt_secret.txt:32"; do
    name="${pair%%:*}"
    bytes="${pair##*:}"
    target="$SECRETS_DIR/$name"
    if [ -f "$target" ]; then
        echo "[OK] Existant conservé : secrets/$name"
    else
        gen_secret "$bytes" > "$target"
        chmod 600 "$target"
        echo "[+] Secret généré : secrets/$name"
    fi
done
