FROM python:3.13-slim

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
RUN pip install ./packages/engine -r ./backend/requirements.txt

COPY backend ./backend

RUN useradd --create-home --shell /bin/bash quantumpatch \
    && chown -R quantumpatch:quantumpatch /app
USER quantumpatch

WORKDIR /app/backend
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
