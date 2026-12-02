"""Detection events: what happened, how bad, and why."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Event:
    ts: int
    type: str  # origin_change | more_specific | roa_invalid | flap
    severity: Severity
    prefix: str
    detail: str
    origin_asn: int | None = None
    expected_asns: tuple[int, ...] = ()
    peer_asn: int | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["expected_asns"] = list(self.expected_asns)
        return d

    def line(self) -> str:
        origin = f"AS{self.origin_asn}" if self.origin_asn else "unknown origin"
        return f"[{self.severity.value.upper()}] {self.type}: {self.prefix} from {origin} - {self.detail}"


class EventLog:
    """Append-only JSONL event log."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.events: list[Event] = []

    def record(self, event: Event) -> None:
        self.events.append(event)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event.to_dict()) + "\n")

    def by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for e in self.events:
            counts[e.type] = counts.get(e.type, 0) + 1
        return counts


def read_events(path: str | Path, limit: int | None = None) -> list[Event]:
    p = Path(path)
    if not p.exists():
        return []
    events: list[Event] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        d = json.loads(line)
        events.append(
            Event(
                ts=int(d["ts"]),
                type=d["type"],
                severity=Severity(d["severity"]),
                prefix=d["prefix"],
                detail=d["detail"],
                origin_asn=d.get("origin_asn"),
                expected_asns=tuple(d.get("expected_asns") or ()),
                peer_asn=d.get("peer_asn"),
            )
        )
    return events[-limit:] if limit else events
