"""Detection engine: evaluate BGP updates against policy, RPKI and churn."""

from __future__ import annotations

from .events import Event, Severity
from .policy import Policy, WatchedPrefix
from .prefixes import is_more_specific_of
from .ris import Update
from .rpki import RoaState, Vrp, validate
from .state import StateTable


class Detector:
    def __init__(
        self,
        policy: Policy,
        vrps: list[Vrp] | None = None,
        state: StateTable | None = None,
    ) -> None:
        self.policy = policy
        self.vrps = vrps or []
        self.state = state or StateTable()
        self.updates_seen = 0
        self.announcements = 0
        self.withdrawals = 0
        self.roa_invalid = 0

    def _watched(self, upd: Update) -> list[tuple[WatchedPrefix, bool]]:
        """Watched prefixes this update touches: (watch, is_more_specific)."""
        hits = []
        for w in self.policy.prefixes:
            if upd.prefix == w.prefix:
                hits.append((w, False))
            elif is_more_specific_of(upd.prefix, w.prefix):
                hits.append((w, True))
        return hits

    def process(self, upd: Update) -> list[Event]:
        self.updates_seen += 1
        if upd.kind == "announce":
            self.announcements += 1
        else:
            self.withdrawals += 1
        st = self.state.record(upd)
        events: list[Event] = []
        if upd.peer_asn in self.policy.ignored_peer_asns:
            return events

        # Flap detection runs for announces and withdraws alike.
        churn = st.churn_in_window(upd.ts, self.policy.flap_window_seconds)
        if churn >= self.policy.flap_threshold and (
            st.last_flap_alert is None
            or upd.ts - st.last_flap_alert >= self.policy.flap_window_seconds
        ):
            st.last_flap_alert = upd.ts
            events.append(
                Event(
                    ts=upd.ts,
                    type="flap",
                    severity=Severity.WARNING,
                    prefix=str(upd.prefix),
                    detail=(
                        f"{churn} announce/withdraw events in {self.policy.flap_window_seconds}s"
                    ),
                    origin_asn=upd.origin_asn,
                    peer_asn=upd.peer_asn,
                )
            )

        if upd.kind != "announce":
            return events

        # RPKI origin validation.
        if self.policy.rpki and self.vrps and upd.origin_asn is not None:
            roa, vrp = validate(upd.prefix, upd.origin_asn, self.vrps)
            if roa is RoaState.INVALID and vrp is not None:
                self.roa_invalid += 1
                events.append(
                    Event(
                        ts=upd.ts,
                        type="roa_invalid",
                        severity=Severity.CRITICAL,
                        prefix=str(upd.prefix),
                        detail=(
                            f"RPKI invalid: ROA covers {vrp.prefix} maxLength "
                            f"{vrp.max_length} for AS{vrp.asn}"
                        ),
                        origin_asn=upd.origin_asn,
                        expected_asns=(vrp.asn,),
                        peer_asn=upd.peer_asn,
                    )
                )

        # Watch policy: origin change and more-specific hijack.
        if upd.origin_asn is not None:
            for watch, more_specific in self._watched(upd):
                if upd.origin_asn in watch.expected_origins:
                    continue
                etype = "more_specific" if more_specific else "origin_change"
                watched = watch.prefix
                detail = (
                    f"more-specific of watched {watched}"
                    if more_specific
                    else f"origin changed for watched {watched}"
                )
                events.append(
                    Event(
                        ts=upd.ts,
                        type=etype,
                        severity=Severity.CRITICAL,
                        prefix=str(upd.prefix),
                        detail=detail,
                        origin_asn=upd.origin_asn,
                        expected_asns=watch.expected_origins,
                        peer_asn=upd.peer_asn,
                    )
                )
        return events

    def run(self, updates: list[Update], event_log=None) -> list[Event]:
        all_events: list[Event] = []
        for upd in updates:
            for ev in self.process(upd):
                all_events.append(ev)
                if event_log is not None:
                    event_log.record(ev)
        return all_events
