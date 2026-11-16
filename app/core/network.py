"""Client IP resolution. X-Forwarded-For is trusted ONLY from configured proxies."""
from __future__ import annotations

import ipaddress


def _in(ip: str, networks) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in networks)


def resolve_client_ip(peer_ip: str | None, xff_header: str | None, trusted_proxies) -> str | None:
    if peer_ip is None:
        return None
    if not trusted_proxies or not _in(peer_ip, trusted_proxies) or not xff_header:
        return peer_ip
    # Walk from the right; first hop that is not a trusted proxy is the client.
    hops = [h.strip() for h in xff_header.split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            return peer_ip  # malformed chain: fall back to the peer
        if not _in(hop, trusted_proxies):
            return hop
    return peer_ip
