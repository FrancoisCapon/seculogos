#!/bin/sh
set -eu

if [ ! -f "${DB_APP_PASSWORD_FILE:-/run/secrets/db_app_password}" ]; then
    echo "Secret db_app_password introuvable" >&2
    exit 1
fi

APP_PWD="$(tr -d '\r\n' < "${DB_APP_PASSWORD_FILE:-/run/secrets/db_app_password}")"

psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" \
     -v app_pwd="$APP_PWD" \
     -f /docker-entrypoint-initdb.d/init.sql.tmpl
