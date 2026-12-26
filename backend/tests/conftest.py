import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
_db = Path(tempfile.mkdtemp()) / "test.db"
os.environ.update(
    DATABASE_URL=os.environ.get("TEST_DATABASE_URL", f"sqlite:///{_db}"),
    SECRET_KEY="test-secret-key-that-is-long-enough-123456",
    ADMIN_EMAIL="admin@example.com",
    ADMIN_PASSWORD="AdminPass123",
    VIRUSTOTAL_API_KEY="",
    SAFE_BROWSING_API_KEY="",
)

import pytest
from fastapi.testclient import TestClient

from app.config.database import Base, engine
from app.main import app
from app.middleware import rate_limit


@pytest.fixture
def client():
    Base.metadata.drop_all(engine)
    rate_limit.reset()
    with TestClient(app) as test_client:
        yield test_client


def auth_header(client, email="asha@example.com", password="Passw0rd123", register=True):
    if register:
        response = client.post("/api/auth/register", json={"name": "Asha", "email": email, "password": password})
    else:
        response = client.post("/api/auth/login", json={"email": email, "password": password})
    assert response.status_code in (200, 201), response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}
