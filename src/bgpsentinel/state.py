"""Per-prefix routing state: current origin, path, churn counters."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .prefixes import Network
from .ris import Update


@dataclass
class PrefixState:
    prefix: Network
    origin_asn: int | None = None
    as_path: tuple[int, ...] = ()
    peers: set[int] = field(default_factory=set)
    announcements: int = 0
    withdrawals: int = 0
    first_seen: int | None = None
    last_seen: int | None = None
    churn: deque[int] = field(default_factory=deque)  # event timestamps, for flap detection
    last_flap_alert: int | None = None

    def record(self, upd: Update) -> None:
        self.churn.append(upd.ts)
        self.last_seen = upd.ts
        if self.first_seen is None:
            self.first_seen = upd.ts
        if upd.kind == "announce":
            self.announcements += 1
            self.origin_asn = upd.origin_asn
            self.as_path = upd.as_path
            self.peers.add(upd.peer_asn)
        else:
            self.withdrawals += 1

    def churn_in_window(self, now: int, window: int) -> int:
        cutoff = now - window
        while self.churn and self.churn[0] < cutoff:
            self.churn.popleft()
        return len(self.churn)


class StateTable:
    def __init__(self) -> None:
        self._states: dict[str, PrefixState] = {}

    def record(self, upd: Update) -> PrefixState:
        key = str(upd.prefix)
        st = self._states.get(key)
        if st is None:
            st = self._states[key] = PrefixState(prefix=upd.prefix)
        st.record(upd)
        return st

    def get(self, prefix: Network) -> PrefixState | None:
        return self._states.get(str(prefix))

    def all(self) -> list[PrefixState]:
        return sorted(
            self._states.values(),
            key=lambda s: (s.prefix.version, int(s.prefix.network_address), s.prefix.prefixlen),
        )

    def __len__(self) -> int:
        return len(self._states)
