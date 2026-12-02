"""Optional live mode: stream from the RIPE RIS Live websocket.

Needs the 'live' extra: pip install bgp-sentinel[live]
Not covered by the test suite (requires network access to ris-live.ripe.net).
"""

from __future__ import annotations

import json

from .ris import parse_ris_line

RIS_LIVE_URL = "wss://ris-live.ripe.net/v1/ws/"


def stream_live(detector, event_log, on_event=None) -> None:
    try:
        import websocket  # type: ignore
    except ImportError as exc:
        raise SystemExit(
            "live mode needs websocket-client: pip install bgp-sentinel[live]"
        ) from exc

    ws = websocket.create_connection(RIS_LIVE_URL)
    ws.send(json.dumps({"type": "ris_subscribe", "data": {"type": "UPDATE"}}))
    try:
        while True:
            for upd in parse_ris_line(ws.recv()):
                for ev in detector.process(upd):
                    event_log.record(ev)
                    if on_event:
                        on_event(ev)
    finally:
        ws.close()
