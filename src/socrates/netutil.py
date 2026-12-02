"""Internal-vs-external address classification.

Python's ``ip_address(...).is_private`` also returns True for the IETF
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and other
special-purpose blocks. For SOC decisions we need a narrower, explicit
definition: addresses an organisation actually routes internally.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache

_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918
    "100.64.0.0/10",                                     # RFC 6598 carrier-grade NAT
    "127.0.0.0/8", "169.254.0.0/16",                     # loopback, link-local
    "::1/128", "fc00::/7", "fe80::/10",                  # IPv6 loopback, ULA, link-local
)]


@lru_cache(maxsize=4096)
def ip_scope(value: str) -> str | None:
    """'internal', 'external', or None if ``value`` is not an IP address."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return "internal" if any(ip in n for n in _INTERNAL if n.version == ip.version) else "external"


def is_internal(value: str) -> bool:
    return ip_scope(value) == "internal"


def is_external(value: str) -> bool:
    return ip_scope(value) == "external"
