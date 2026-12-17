# Stage 1 : Build des dépendances Python (compilateurs isolés du runtime final)
FROM python:3.12-slim AS builder

WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2 : Image runtime minimale et non-root
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Création d'un utilisateur et groupe dédiés non-privilégiés (UID/GID 10001)
RUN groupadd --gid 10001 appgroup && \
    useradd --uid 10001 --gid 10001 --shell /sbin/nologin --no-create-home appuser

COPY --from=builder /install /usr/local
COPY --chown=10001:10001 app.py /app/app.py

USER 10001:10001
EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
