"""RPKI route origin validation (RFC 6811) against a table of VRPs.

A VRP (Validated ROA Payload) says: "this ASN may originate this prefix,
up to maxLength". The table can come from any RPKI validator export
(routinator, rpki-client, Cloudflare) as JSON.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .prefixes import Network, covers, parse


class RoaState(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    NOT_FOUND = "not_found"


@dataclass(frozen=True)
class Vrp:
    asn: int
    prefix: Network
    max_length: int

    def covers(self, pfx: Network) -> bool:
        return covers(self.prefix, pfx) and pfx.prefixlen <= self.max_length


def load_vrps(path: str | Path) -> list[Vrp]:
    """Load VRPs from JSON: either a list, or a validator export with 'roas'."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = raw.get("roas", raw) if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise TypeError("VRP file must be a JSON list or an object with a 'roas' list")
    vrps: list[Vrp] = []
    for e in entries:
        try:
            asn = int(str(e["asn"]).upper().removeprefix("AS"))
            net = parse(e["prefix"])
            max_length = int(e.get("maxLength", e.get("max_length", net.prefixlen)))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"bad VRP entry: {e!r}") from exc
        if max_length < net.prefixlen:
            raise ValueError(f"VRP maxLength below prefix length: {e!r}")
        vrps.append(Vrp(asn, net, max_length))
    return vrps


def validate(prefix: Network, origin_asn: int, vrps: list[Vrp]) -> tuple[RoaState, Vrp | None]:
    """Validate (prefix, origin AS). Returns the state and the VRP that decided it."""
    covering = [v for v in vrps if v.covers(prefix)]
    if not covering:
        return RoaState.NOT_FOUND, None
    for v in covering:
        if v.asn == origin_asn:
            return RoaState.VALID, v
    # Most specific covering VRP is the most useful explanation.
    covering.sort(key=lambda v: v.prefix.prefixlen, reverse=True)
    return RoaState.INVALID, covering[0]
