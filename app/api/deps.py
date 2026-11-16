"""Thin dependencies. These do NOT authorize: the PEP already decided.
They only expose the decision context and request metadata to services."""
from fastapi import Request

from app.core.errors import ServiceError
from app.services.context import RequestMeta, meta_from


def request_meta(request: Request) -> RequestMeta:
    return meta_from(request)


def authed_meta(request: Request) -> RequestMeta:
    meta = meta_from(request)
    if meta.auth is None:  # defence in depth: should be unreachable behind the PEP
        raise ServiceError(401, "No autenticado")
    return meta
