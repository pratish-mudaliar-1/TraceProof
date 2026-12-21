"""Pytest fixtures for disposable SQLite databases and generated ML-DSA-65 keys."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app, initialize_system

TEST_PASSWORDS = {
    "analyst": "AnalystPass!2026",
    "reviewer": "ReviewerPass!2026",
    "auditor": "AuditorPass!2026",
}


@pytest.fixture()
def env_paths(tmp_path: Path) -> tuple[Path, Path]:
    db_path = tmp_path / "test_traceproof.db"
    keys_dir = tmp_path / "keys"
    initialize_system(
        db_path=db_path,
        keys_dir=keys_dir,
        passphrase="test-key-passphrase",
        explicit_passwords=TEST_PASSWORDS,
    )
    return db_path, keys_dir


@pytest.fixture()
def client(env_paths: tuple[Path, Path]) -> Iterator[TestClient]:
    db_path, keys_dir = env_paths
    app = create_app(db_path=db_path, keys_dir=keys_dir, passphrase="test-key-passphrase")
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        yield c


def login_as(client: TestClient, username: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": TEST_PASSWORDS[username]},
    )
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    client.headers.update({"X-CSRF-Token": csrf})
    return csrf
