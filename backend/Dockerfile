FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# git is required for repository cloning/diffing; nodejs is used by verifier syntax checks
RUN apt-get update \
    && apt-get install -y --no-install-recommends git nodejs ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install decoupled core engine package first, then backend dependencies
COPY packages/engine ./packages/engine
COPY backend/requirements.txt ./backend/requirements.txt
# pip goes afterwards: the running app never installs anything, and pip carries its own copies of other packages
RUN pip install "./packages/engine[parsers]" -r ./backend/requirements.txt \
    && pip uninstall --yes --root-user-action=ignore pip

COPY backend ./backend

# /data/repos holds cloned repositories (a volume in docker-compose.yml); it must be
# owned by the app user so a freshly created volume is writable.
RUN useradd --create-home --shell /bin/bash quantumpatch \
    && mkdir -p /data/repos \
    && chown -R quantumpatch:quantumpatch /app /data/repos
USER quantumpatch

WORKDIR /app/backend
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
