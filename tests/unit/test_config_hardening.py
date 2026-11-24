"""SEC-05/SEC-08 regression: unsafe configurations are refused at boot."""
import os
from pathlib import Path

import pytest
from pydantic import ValidationError


def _settings(**kw):
    from app.core.config import Settings
    base = {k: os.environ[k] for k in ("DATABASE_URL", "REDIS_URL", "JWT_PRIVATE_KEY", "JWT_PUBLIC_KEY",
                                       "MFA_ENCRYPTION_KEY", "AUDIT_SIGNING_KEY") if k in os.environ}
    return Settings(**{**base, **kw})


@pytest.fixture(autouse=True)
def _need_env():
    from app.core.config import _load_file_backed_env
    _load_file_backed_env()


@pytest.mark.parametrize("nets", ["172.16.0.0/12", "0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16", "::/0"])
def test_broad_admin_networks_rejected(nets):
    with pytest.raises(ValidationError, match="demasiado amplio"):
        _settings(ADMIN_ALLOWED_NETWORKS=nets)


def test_broad_admin_networks_require_explicit_opt_in():
    assert _settings(ADMIN_ALLOWED_NETWORKS="10.0.0.0/8", ALLOW_BROAD_ADMIN_NETWORKS=True)


def test_management_network_and_gateway_accepted():
    s = _settings(ADMIN_ALLOWED_NETWORKS="172.30.10.1/32,192.168.50.0/24")
    assert len(s.admin_networks) == 2


def test_default_allowlist_is_loopback_only():
    from app.core.config import Settings
    assert Settings.model_fields["ADMIN_ALLOWED_NETWORKS"].default == "127.0.0.1/32,::1/128"


def test_env_example_matches_secure_compose_defaults():
    """The optional example must not undo TLS or add a broad management CIDR."""
    env_path = Path(__file__).resolve().parents[2] / ".env.example"
    entries = dict(line.split("=", 1) for line in env_path.read_text().splitlines()
                   if line and not line.startswith("#") and "=" in line)
    assert entries["PUBLIC_BASE_URL"] == "https://localhost"
    assert entries["COOKIE_SECURE"] == "true"
    assert entries["ADMIN_ALLOWED_NETWORKS"] == "172.30.10.1/32"
    assert "172.16.0.0/12" not in env_path.read_text()


@pytest.mark.parametrize("proxies", ["0.0.0.0/0", "172.16.0.0/12"])
def test_broad_trusted_proxies_rejected(proxies):
    with pytest.raises(ValidationError, match="TRUSTED_PROXIES"):
        _settings(TRUSTED_PROXIES=proxies)


@pytest.mark.parametrize("kw,msg", [
    ({"COOKIE_SECURE": False}, "COOKIE_SECURE"),
    ({"ENABLE_DOCS": True}, "ENABLE_DOCS"),
    ({"PUBLIC_BASE_URL": "http://x"}, "https"),
])
def test_hardened_profile_rejects_insecure_settings(kw, msg):
    good = {"DEPLOYMENT_PROFILE": "hardened", "COOKIE_SECURE": True, "ENABLE_DOCS": False,
            "PUBLIC_BASE_URL": "https://secureid.lab"}
    assert _settings(**good)
    with pytest.raises(ValidationError, match=msg):
        _settings(**{**good, **kw})


def test_trusted_origins_derived_from_public_url():
    s = _settings(PUBLIC_BASE_URL="https://SecureID.lab/", CSRF_TRUSTED_ORIGINS="https://admin.secureid.lab")
    assert s.trusted_origins == {"https://secureid.lab", "https://admin.secureid.lab"}
