"""Human-readable collection summary."""

from __future__ import annotations

from .detect import Detector
from .events import Event, Severity

_ORDER = {Severity.CRITICAL: 0, Severity.WARNING: 1, Severity.INFO: 2}


def render_report(det: Detector, events: list[Event]) -> str:
    lines = [
        "BGP Sentinel collection summary",
        "===============================",
        (
            f"Updates processed : {det.updates_seen} "
            f"({det.announcements} announcements, {det.withdrawals} withdrawals)"
        ),
        f"Prefixes tracked  : {len(det.state)}",
        f"RPKI invalid      : {det.roa_invalid}",
        f"Events raised     : {len(events)}",
    ]
    if events:
        lines.append("")
        lines.append("Events:")
        for e in sorted(events, key=lambda e: (_ORDER[e.severity], e.ts)):
            lines.append(f"  {e.line()}")
    lines.append("")
    lines.append("Tracked prefixes:")
    for st in det.state.all():
        origin = f"AS{st.origin_asn}" if st.origin_asn is not None else "withdrawn"
        lines.append(
            f"  {st.prefix!s:<20} origin {origin:<12} ann {st.announcements} wdn {st.withdrawals}"
        )
    return "\n".join(lines) + "\n"
