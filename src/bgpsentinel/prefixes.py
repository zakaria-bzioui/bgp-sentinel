"""Prefix helpers built on the stdlib ipaddress module."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network, ip_network

Network = IPv4Network | IPv6Network


def parse(prefix: str) -> Network:
    """Parse a prefix, tolerating host bits set (203.0.113.7/24 -> 203.0.113.0/24)."""
    try:
        return ip_network(prefix, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid prefix {prefix!r}: {exc}") from exc


def covers(outer: Network, inner: Network) -> bool:
    """True when outer covers inner (same address family, inner is a subnet of outer)."""
    if outer.version != inner.version:
        return False
    return inner.subnet_of(outer)


def is_more_specific_of(child: Network, parent: Network) -> bool:
    """True when child is strictly more specific than parent (a /25 inside a /24)."""
    return covers(parent, child) and child.prefixlen > parent.prefixlen


def normalize(prefix: str) -> str:
    """Canonical string form of a prefix."""
    return str(parse(prefix))
