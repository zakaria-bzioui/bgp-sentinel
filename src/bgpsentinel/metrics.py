"""Prometheus textfile exporter output (node_exporter textfile collector)."""

from __future__ import annotations

from .detect import Detector
from .events import Event


def render_metrics(det: Detector, events: list[Event]) -> str:
    lines: list[str] = []

    def metric(name: str, mtype: str, doc: str, value, labels: dict[str, str] | None = None):
        lines.append(f"# HELP {name} {doc}")
        lines.append(f"# TYPE {name} {mtype}")
        if labels:
            lab = ",".join(f'{k}="{v}"' for k, v in labels.items())
            lines.append(f"{name}{{{lab}}} {value}")
        else:
            lines.append(f"{name} {value}")

    metric(
        "bgpsentinel_updates_total",
        "counter",
        "BGP updates processed",
        det.updates_seen,
    )
    metric(
        "bgpsentinel_announcements_total",
        "counter",
        "BGP announcements processed",
        det.announcements,
    )
    metric(
        "bgpsentinel_withdrawals_total",
        "counter",
        "BGP withdrawals processed",
        det.withdrawals,
    )
    metric(
        "bgpsentinel_prefixes_tracked",
        "gauge",
        "Prefixes currently tracked",
        len(det.state),
    )
    metric(
        "bgpsentinel_roa_invalid_total",
        "counter",
        "Announcements failing RPKI origin validation",
        det.roa_invalid,
    )

    by_type: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for e in events:
        by_type[e.type] = by_type.get(e.type, 0) + 1
        by_sev[e.severity.value] = by_sev.get(e.severity.value, 0) + 1
    lines.append("# HELP bgpsentinel_events_total Detection events raised")
    lines.append("# TYPE bgpsentinel_events_total counter")
    for t, n in sorted(by_type.items()):
        lines.append(f'bgpsentinel_events_total{{type="{t}"}} {n}')
    lines.append("# HELP bgpsentinel_events_by_severity Detection events by severity")
    lines.append("# TYPE bgpsentinel_events_by_severity counter")
    for s, n in sorted(by_sev.items()):
        lines.append(f'bgpsentinel_events_by_severity{{severity="{s}"}} {n}')

    lines.append("# HELP bgpsentinel_prefix_origin_asn Current origin ASN per tracked prefix")
    lines.append("# TYPE bgpsentinel_prefix_origin_asn gauge")
    for st in det.state.all():
        if st.origin_asn is not None:
            lines.append(f'bgpsentinel_prefix_origin_asn{{prefix="{st.prefix}"}} {st.origin_asn}')
    return "\n".join(lines) + "\n"
