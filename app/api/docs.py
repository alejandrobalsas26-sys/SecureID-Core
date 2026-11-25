"""F-11: self-hosted Swagger UI (lab profile only; hardened requires ENABLE_DOCS=false).

Served as plain Starlette routes (not APIRoutes, so they are not part of the OpenAPI schema
nor of the PEP registry); the PEP lets them through only by name (PUBLIC_SYSTEM_ROUTES) and
only while ENABLE_DOCS is true. The page loads nothing from third parties and contains no
inline script, so SecurityHeadersMiddleware can send a strict CSP for /docs.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response

STATIC = Path(__file__).resolve().parent.parent / "static" / "swagger"
ASSETS = {
    "swagger-ui-bundle.js": "application/javascript; charset=utf-8",
    "swagger-ui.css": "text/css; charset=utf-8",
    "swagger-init.js": "application/javascript; charset=utf-8",
    "favicon-32x32.png": "image/png",
}
_PAGE = """<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>{title} — API docs</title>
<link rel="icon" type="image/png" href="/docs/static/favicon-32x32.png">
<link rel="stylesheet" href="/docs/static/swagger-ui.css"></head>
<body><div id="swagger-ui"></div>
<script src="/docs/static/swagger-ui-bundle.js"></script>
<script src="/docs/static/swagger-init.js"></script>
</body></html>"""


@lru_cache
def _asset(name: str) -> bytes:
    return (STATIC / name).read_bytes()


def install(app, title: str) -> None:
    page = _PAGE.format(title=title.replace("<", "").replace(">", ""))

    async def swagger_ui_html(request: Request) -> HTMLResponse:
        return HTMLResponse(page)

    async def swagger_ui_asset(request: Request) -> Response:
        name = request.path_params["name"]
        if name not in ASSETS:  # allowlist: no path traversal, no directory listing
            return Response(status_code=404)
        return Response(_asset(name), media_type=ASSETS[name], headers={"cache-control": "public, max-age=3600"})

    app.add_route("/docs", swagger_ui_html, methods=["GET"], name="swagger_ui_html", include_in_schema=False)
    app.add_route("/docs/static/{name}", swagger_ui_asset, methods=["GET"], name="swagger_ui_asset",
                  include_in_schema=False)
