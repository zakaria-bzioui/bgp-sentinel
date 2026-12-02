"""Watch policy: which prefixes are yours and who may originate them."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .prefixes import Network, parse

DEFAULT_FLAP_WINDOW = 900  # seconds
DEFAULT_FLAP_THRESHOLD = 6  # announce+withdraw events in the window


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class WatchedPrefix:
    prefix: Network
    expected_origins: tuple[int, ...]
    description: str = ""


@dataclass(frozen=True)
class Policy:
    prefixes: tuple[WatchedPrefix, ...]
    rpki: bool = True
    flap_window_seconds: int = DEFAULT_FLAP_WINDOW
    flap_threshold: int = DEFAULT_FLAP_THRESHOLD
    ignored_peer_asns: frozenset[int] = field(default_factory=frozenset)


def load_policy(path: str | Path) -> Policy:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    raw = data.get("prefixes")
    if not isinstance(raw, list) or not raw:
        raise PolicyError("policy must contain a non-empty 'prefixes' list")
    watched: list[WatchedPrefix] = []
    seen: set[str] = set()
    for item in raw:
        try:
            net = parse(str(item["prefix"]))
            origins = tuple(int(a) for a in item["expected_origins"])
        except (KeyError, TypeError, ValueError) as exc:
            raise PolicyError(f"bad policy entry: {item!r}") from exc
        if not origins:
            raise PolicyError(f"policy entry without expected origins: {item!r}")
        if str(net) in seen:
            raise PolicyError(f"duplicate watched prefix: {net}")
        seen.add(str(net))
        watched.append(WatchedPrefix(net, origins, str(item.get("description", ""))))
    window = int(data.get("flap_window_seconds", DEFAULT_FLAP_WINDOW))
    threshold = int(data.get("flap_threshold", DEFAULT_FLAP_THRESHOLD))
    if window <= 0 or threshold < 2:
        raise PolicyError("flap_window_seconds must be > 0 and flap_threshold >= 2")
    ignored = frozenset(int(a) for a in data.get("ignored_peer_asns", []) or [])
    return Policy(
        prefixes=tuple(watched),
        rpki=bool(data.get("rpki", True)),
        flap_window_seconds=window,
        flap_threshold=threshold,
        ignored_peer_asns=ignored,
    )
