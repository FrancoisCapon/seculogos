"""API de démonstration — Fil rouge Docker (MS Cyber SCID, Module 4).

Illustre :
- Secrets lus au runtime (/run/secrets)
- Hachage des mots de passe avec Argon2id (jamais MD5/SHA-1)
- Requêtes SQL paramétrées (anti-injection SQL)
- Propagation du Sujet vers PostgreSQL pour le Row-Level Security (RLS)
- Journalisation AAA (stdout JSON + table secu_app.audit_logs)
- Gestion propre des erreurs (aucune fuite de stack trace)
"""

from __future__ import annotations

import json
import logging
import os
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import token
from typing import Iterator

import jwt
import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("seculogos.api")

ph = PasswordHasher()  # Argon2id par défaut dans argon2-cffi
bearer_scheme = HTTPBearer(auto_error=False)


def _read_secret(env_file_var: str) -> str:
    path = os.environ.get(env_file_var, "")
    if not path or not os.path.isfile(path):
        raise RuntimeError(f"Secret manquant pour {env_file_var}")
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def _db_dsn() -> str:
    host = os.environ.get("DB_HOST", "postgres")
    port = os.environ.get("DB_PORT", "5432")
    dbname = os.environ.get("DB_NAME", "seculogos")
    user = os.environ.get("DB_USER", "app_api")
    password = _read_secret("DB_PASSWORD_FILE")
    return f"host={host} port={port} dbname={dbname} user={user} password={password}"


@contextmanager
def get_db_conn() -> Iterator[psycopg.Connection]:
    with psycopg.connect(_db_dsn()) as conn:
        yield conn


def log_audit(conn: psycopg.Connection | None, actor: str, action: str, outcome: str, detail: str = "") -> None:
    """Journalise l'événement AAA en JSON (stdout) et en base si possible."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "outcome": outcome,
        "detail": detail,
    }
    logger.info(json.dumps(event, ensure_ascii=False))
    if conn is not None:
        conn.execute(
            "INSERT INTO secu_app.audit_logs (actor, action, outcome, detail) VALUES (%s, %s, %s, %s)",
            (actor, action, outcome, detail),
        )


app = FastAPI(title="SecuLogOS Fil Rouge API", docs_url=None, redoc_url=None)


@app.exception_handler(Exception)
async def safe_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Ne jamais exposer de trace technique (stack trace) au client."""
    logger.error(json.dumps({"event": "unhandled_error", "path": str(request.url.path), "error": type(exc).__name__}))
    return JSONResponse(status_code=500, content={"detail": "Erreur interne du serveur"})


class Credentials(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(..., min_length=12, max_length=128)


class NoteCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=120)
    content: str = Field(..., min_length=1, max_length=2000)


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict:
    if creds is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentification requise")
    secret = _read_secret("JWT_SECRET_FILE")
    try:
        payload = jwt.decode(creds.credentials, secret, algorithms=["HS256"])
        return {"user_id": int(payload["sub"]), "username": str(payload["username"])}
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Jeton invalide ou expiré")


@app.get("/health")
def healthcheck() -> dict:
    with get_db_conn() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(body: Credentials) -> dict:
    pwd_hash = ph.hash(body.password)
    with get_db_conn() as conn:
        try:
            row = conn.execute(
                "INSERT INTO secu_app.users (username, password_hash) VALUES (%s, %s) RETURNING id",
                (body.username, pwd_hash),
            ).fetchone()
            log_audit(conn, body.username, "register", "success")
            conn.commit()
            return {"id": row[0], "username": body.username}
        except UniqueViolation:
            conn.rollback()
            log_audit(None, body.username, "register", "failure", "username_exists")
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Nom d'utilisateur indisponible")


@app.post("/auth/login")
def login(body: Credentials) -> dict:
    with get_db_conn() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM secu_app.users WHERE username = %s",
            (body.username,),
        ).fetchone()

        if row is None:
            log_audit(conn, body.username, "login", "failure", "unknown_user")
            conn.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identifiants invalides")

        user_id, stored_hash = row
        try:
            ph.verify(stored_hash, body.password)
        except VerifyMismatchError:
            log_audit(conn, body.username, "login", "failure", "bad_password")
            conn.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identifiants invalides")

        if ph.check_needs_rehash(stored_hash):
            conn.execute("UPDATE secu_app.users SET password_hash = %s WHERE id = %s", (ph.hash(body.password), user_id))

        log_audit(conn, body.username, "login", "success")
        conn.commit()

    secret = _read_secret("JWT_SECRET_FILE")
    token = jwt.encode(
        {
            "sub": str(user_id),
            "username": body.username,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=30),
        },
        secret,
        algorithm="HS256",
    )
    return {"access_token": token, "token_type": "bearer"}


@app.get("/notes")
def list_notes(user: dict = Depends(get_current_user)) -> list[dict]:
    """Lecture filtrée par le Row-Level Security (RLS) de PostgreSQL."""
    with get_db_conn() as conn:
        conn.execute("SELECT set_config('app.current_user_id', %s, true)", (str(user["user_id"]),))
        rows = conn.execute(
            "SELECT id, title, content, created_at FROM secu_app.notes ORDER BY id DESC"
        ).fetchall()
        log_audit(conn, user["username"], "list_notes", "success", f"count={len(rows)}")
        conn.commit()
    return [
        {"id": r[0], "title": r[1], "content": r[2], "created_at": r[3].isoformat()}
        for r in rows
    ]


@app.post("/notes", status_code=status.HTTP_201_CREATED)
def create_note(body: NoteCreate, user: dict = Depends(get_current_user)) -> dict:
    """Création soumise à la politique RLS WITH CHECK."""
    with get_db_conn() as conn:
        conn.execute("SELECT set_config('app.current_user_id', %s, true)", (str(user["user_id"]),))
        row = conn.execute(
            "INSERT INTO secu_app.notes (owner_id, title, content) VALUES (%s, %s, %s) RETURNING id, created_at",
            (user["user_id"], body.title, body.content),
        ).fetchone()
        log_audit(conn, user["username"], "create_note", "success", f"note_id={row[0]}")
        conn.commit()
    return {"id": row[0], "title": body.title, "created_at": row[1].isoformat()}
