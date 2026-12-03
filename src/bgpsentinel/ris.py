"""Parsing of RIPE RIS Live BGP update messages (JSON over WebSocket format).

RIS Live streams one JSON object per message. An UPDATE carries lists of
announced and withdrawn prefixes plus the AS path. One RIS message therefore
expands to several ``Update`` records, one per prefix.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .prefixes import Network, parse


class RisParseError(ValueError):
    """A RIS line could not be parsed."""


@dataclass(frozen=True)
class Update:
    """A single-prefix BGP update."""

    kind: str  # "announce" or "withdraw"
    prefix: Network
    ts: int
    peer_asn: int
    as_path: tuple[int, ...] = field(default_factory=tuple)
    origin_asn: int | None = None  # None when the path ends in an AS_SET or is empty
    communities: tuple[str, ...] = field(default_factory=tuple)


def _origin_from_path(path: list[Any]) -> int | None:
    if not path:
        return None
    last = path[-1]
    if isinstance(last, list):  # AS_SET: origin is ambiguous
        return None
    return int(last)


def _flat_path(path: list[Any]) -> tuple[int, ...]:
    out: list[int] = []
    for hop in path:
        if isinstance(hop, list):
            out.extend(int(a) for a in hop)
        else:
            out.append(int(hop))
    return tuple(out)


def parse_ris_message(data: dict[str, Any]) -> list[Update]:
    """Expand one RIS Live ``data`` payload into per-prefix updates."""
    if data.get("type", "UPDATE") != "UPDATE":
        return []
    try:
        ts = int(data["timestamp"])
        peer_asn = int(data["peer_asn"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RisParseError(f"RIS message missing timestamp/peer_asn: {data!r}") from exc

    path_raw = data.get("path") or []
    as_path = _flat_path(path_raw)
    origin = _origin_from_path(path_raw)
    communities = tuple(":".join(str(x) for x in c) for c in data.get("communities") or [])

    updates: list[Update] = []
    for ann in data.get("announcements") or []:
        for pfx in ann.get("prefixes") or []:
            try:
                net = parse(pfx)
            except ValueError as exc:
                raise RisParseError(str(exc)) from exc
            updates.append(Update("announce", net, ts, peer_asn, as_path, origin, communities))
    for pfx in data.get("withdrawals") or []:
        try:
            net = parse(pfx)
        except ValueError as exc:
            raise RisParseError(str(exc)) from exc
        updates.append(Update("withdraw", net, ts, peer_asn))
    return updates


def parse_ris_line(line: str) -> list[Update]:
    """Parse one line of a RIS Live stream (or dump)."""
    line = line.strip()
    if not line:
        return []
    try:
        msg = json.loads(line)
    except json.JSONDecodeError as exc:
        raise RisParseError(f"invalid JSON: {exc}") from exc
    if not isinstance(msg, dict):
        raise RisParseError("RIS message is not a JSON object")
    if "type" in msg and msg["type"] != "ris_message":
        return []  # ris_error, ris_subscribe_ok, ...
    data = msg.get("data", msg)
    if not isinstance(data, dict):
        raise RisParseError("RIS 'data' is not a JSON object")
    return parse_ris_message(data)


def parse_ris_stream(lines) -> list[Update]:
    """Parse an iterable of RIS lines, skipping blank lines."""
    updates: list[Update] = []
    for line in lines:
        updates.extend(parse_ris_line(line))
    return updates
