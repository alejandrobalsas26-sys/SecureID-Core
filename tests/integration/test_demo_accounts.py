"""SEC-08 regression: demo accounts cannot survive into a hardened deployment."""
import pytest

from tests.helpers import login


def test_hardened_seed_disables_demo_accounts_and_sessions(client, f, monkeypatch, tmp_path):
    demo = f.user("admin", email="admin@secureid.lab")
    real = f.user(email="real@corp.example")
    tok = f.token(demo)
    import importlib
    import sys
    sys.path.insert(0, "scripts")
    seed = importlib.import_module("seed")
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "hardened")
    monkeypatch.setenv("SECRETS_DIR", str(tmp_path))
    (tmp_path / "demo_credentials.txt").write_text("x")
    assert seed.main() == 0
    assert not (tmp_path / "demo_credentials.txt").exists()
    assert login(client, demo.email).status_code == 401
    assert client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    assert login(client, real.email).status_code == 200  # non-demo accounts untouched


def test_hardened_app_refuses_to_start_with_active_demo_accounts(f, monkeypatch):
    from app.core.config import get_settings
    from app.main import create_app
    f.user(email="auditor@secureid.lab", role="auditor")
    s = get_settings()
    for k, v in {"DEPLOYMENT_PROFILE": "hardened", "COOKIE_SECURE": True, "ENABLE_DOCS": False}.items():
        monkeypatch.setattr(s, k, v)
    from starlette.testclient import TestClient
    with pytest.raises(RuntimeError, match="cuentas demo"):
        with TestClient(create_app()):
            pass
