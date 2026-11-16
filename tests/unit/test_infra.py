import ipaddress

import pytest
import redis

from app.core.network import resolve_client_ip

TRUSTED = (ipaddress.ip_network("10.0.0.2/32"),)


def test_xff_ignored_without_trusted_proxy():
    assert resolve_client_ip("192.168.1.50", "127.0.0.1", ()) == "192.168.1.50"


def test_xff_ignored_from_untrusted_peer():
    assert resolve_client_ip("192.168.1.50", "127.0.0.1", TRUSTED) == "192.168.1.50"


def test_xff_rightmost_untrusted_from_trusted_proxy():
    # attacker prepends a fake hop; the proxy appends the real client
    assert resolve_client_ip("10.0.0.2", "127.0.0.1, 192.168.1.50", TRUSTED) == "192.168.1.50"


def test_malformed_xff_falls_back_to_peer():
    assert resolve_client_ip("10.0.0.2", "garbage", TRUSTED) == "10.0.0.2"


def test_registry_every_route_registered():
    from app.main import create_app
    from app.policies.registry import ENDPOINT_POLICIES
    app = create_app()  # validate_routes() raises on any gap
    public = {n for n, p in ENDPOINT_POLICIES.items() if p.public}
    assert public == {"health:live", "health:ready", "auth:register", "auth:login", "auth:mfa_verify",
                      "auth:refresh", "auth:logout", "auth:reset_request", "auth:reset_confirm"}
    assert len([r for r in app.routes if getattr(r, "name", "") in ENDPOINT_POLICIES]) == len(ENDPOINT_POLICIES)


def test_unregistered_route_blocks_startup():
    from fastapi import FastAPI
    from app.policies.registry import RegistryError, validate_routes
    app = FastAPI(docs_url=None, openapi_url=None, redoc_url=None)

    @app.get("/shadow", name="shadow:endpoint")
    def shadow():
        return {}
    with pytest.raises(RegistryError):
        validate_routes(app)


def test_ratelimit_fails_closed(monkeypatch):
    from app.auth import ratelimit

    def boom(*a, **k):
        raise redis.ConnectionError("down")
    monkeypatch.setattr(ratelimit, "_script", lambda: boom)
    with pytest.raises(ratelimit.RateLimitUnavailable):
        ratelimit.hit("login", "ip:1.2.3.4", 5, 60)
