"""F-11 (VM audit): Swagger UI is self-hosted (no CDN) with a strict CSP; disabled in hardened."""
import pytest


def test_docs_page_uses_only_local_assets_and_strict_csp(client):
    r = client.get("/docs")
    assert r.status_code == 200
    html = r.text
    assert "/docs/static/swagger-ui-bundle.js" in html and "/docs/static/swagger-init.js" in html
    assert "cdn." not in html and "http://" not in html and "https://" not in html
    assert "<script>" not in html  # no inline script: CSP can forbid it
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-eval" not in csp and "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]


@pytest.mark.parametrize("name,ctype", [("swagger-ui-bundle.js", "javascript"), ("swagger-ui.css", "text/css"),
                                        ("swagger-init.js", "javascript"), ("favicon-32x32.png", "image/png")])
def test_assets_served_locally(client, name, ctype):
    r = client.get(f"/docs/static/{name}")
    assert r.status_code == 200 and ctype in r.headers["content-type"] and len(r.content) > 100


@pytest.mark.parametrize("name", ["LICENSE", "..%2F..%2Fmain.py", "PROVENANCE.txt", "x.js"])
def test_asset_allowlist(client, name):
    assert client.get(f"/docs/static/{name}").status_code == 404


def test_vendored_bundle_matches_recorded_provenance():
    import hashlib
    from pathlib import Path
    d = Path(__file__).resolve().parents[2] / "app" / "static" / "swagger"
    prov = (d / "PROVENANCE.txt").read_text()
    for f in ("swagger-ui-bundle.js", "swagger-ui.css"):
        assert hashlib.sha256((d / f).read_bytes()).hexdigest() in prov


def test_docs_absent_when_disabled(monkeypatch):
    from app.core.config import get_settings
    from app.main import create_app
    from tests.conftest import make_client
    monkeypatch.setattr(get_settings(), "ENABLE_DOCS", False)
    app = create_app()
    with make_client(app) as c:
        for path in ("/docs", "/docs/static/swagger-ui-bundle.js", "/openapi.json", "/redoc"):
            assert c.get(path).status_code == 404, path
