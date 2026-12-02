"""Command line interface: run, report, events, validate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detect import Detector
from .events import EventLog, read_events
from .metrics import render_metrics
from .policy import PolicyError, load_policy
from .prefixes import parse
from .report import render_report
from .ris import RisParseError, parse_ris_stream
from .rpki import load_vrps, validate


def _load(path: str):
    return Path(path).read_text(encoding="utf-8").splitlines()


def cmd_run(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except (PolicyError, OSError) as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    vrps = []
    if args.vrps:
        try:
            vrps = load_vrps(args.vrps)
        except (OSError, ValueError) as exc:
            print(f"VRP error: {exc}", file=sys.stderr)
            return 2
    store = Path(args.store)
    store.mkdir(parents=True, exist_ok=True)
    event_log = EventLog(store / "events.jsonl")
    det = Detector(policy, vrps)
    try:
        updates = parse_ris_stream(_load(args.stream))
    except (RisParseError, OSError) as exc:
        print(f"stream error: {exc}", file=sys.stderr)
        return 2
    events = det.run(updates, event_log)
    metrics = render_metrics(det, events)
    (store / "metrics.prom").write_text(metrics, encoding="utf-8")
    if args.metrics:
        Path(args.metrics).write_text(metrics, encoding="utf-8")
    print(render_report(det, events))
    print(f"Events log: {store / 'events.jsonl'}")
    print(f"Metrics   : {store / 'metrics.prom'}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    events = read_events(Path(args.store) / "events.jsonl")
    print(f"{len(events)} event(s) in {args.store}/events.jsonl")
    for e in events:
        print(f"  {e.line()}")
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    for e in read_events(Path(args.store) / "events.jsonl", limit=args.limit):
        print(e.line())
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        vrps = load_vrps(args.vrps)
        net = parse(args.prefix)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    state, vrp = validate(net, args.asn, vrps)
    msg = f"{net} originated by AS{args.asn}: {state.value.upper()}"
    if vrp is not None:
        msg += f" (ROA {vrp.prefix} maxLength {vrp.max_length} AS{vrp.asn})"
    print(msg)
    return 1 if state.value == "invalid" else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bgpsentinel",
        description="BGP prefix monitoring: hijack detection, RPKI validation, flap tracking",
    )
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="process a RIS Live stream file and detect events")
    run.add_argument("--policy", required=True, help="YAML watch policy")
    run.add_argument("--stream", required=True, help="RIS Live JSONL file (or dump)")
    run.add_argument("--vrps", help="RPKI VRP table (JSON)")
    run.add_argument("--store", default="store", help="state/output directory")
    run.add_argument("--metrics", help="also write Prometheus textfile here")
    run.add_argument("--live", action="store_true", help="ignore --stream, use RIS Live websocket")
    run.set_defaults(func=cmd_run)

    rep = sub.add_parser("report", help="summarize the events in a store")
    rep.add_argument("--store", default="store")
    rep.set_defaults(func=cmd_report)

    ev = sub.add_parser("events", help="list detection events from a store")
    ev.add_argument("--store", default="store")
    ev.add_argument("--limit", type=int, default=None)
    ev.set_defaults(func=cmd_events)

    val = sub.add_parser("validate", help="validate one (prefix, ASN) against the VRP table")
    val.add_argument("--vrps", required=True)
    val.add_argument("--prefix", required=True)
    val.add_argument("--asn", type=int, required=True)
    val.set_defaults(func=cmd_validate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "live", False):
        from .live import stream_live

        policy = load_policy(args.policy)
        vrps = load_vrps(args.vrps) if args.vrps else []
        store = Path(args.store)
        store.mkdir(parents=True, exist_ok=True)
        det = Detector(policy, vrps)
        stream_live(det, EventLog(store / "events.jsonl"), on_event=lambda e: print(e.line()))
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
