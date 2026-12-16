"""Shared pytest fixtures: isolated temp SQLite DB, offline LLM mode, rate limiter reset."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

# Ensure deterministic offline mode before importing app modules that load .env
for _var in ("LLM_API_KEYS", "LLM_API_KEY", "LLM_FALLBACK_API_KEYS", "LLM_FALLBACK_API_KEY"):
    os.environ[_var] = " "


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_quantumpatch.db"
    clone_root = tmp_path / "tmp_repos"
    clone_root.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CLONE_ROOT", str(clone_root))
    monkeypatch.setenv("TMP_REPOS_DIR", str(clone_root))
    monkeypatch.setenv("LLM_API_KEYS", " ")
    monkeypatch.setenv("LLM_API_KEY", " ")
    monkeypatch.setenv("LLM_FALLBACK_API_KEYS", " ")
    monkeypatch.setenv("LLM_FALLBACK_API_KEY", " ")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")

    from app.rate_limit import rate_limiter

    rate_limiter.reset()
    yield
    rate_limiter.reset()
