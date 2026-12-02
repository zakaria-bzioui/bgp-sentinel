# Architecture

```mermaid
flowchart LR
    A[RIPE RIS Live<br/>or stream file] -->|JSON updates| B[ris.py<br/>parser]
    B --> C[Update<br/>one per prefix]
    C --> D[state.py<br/>per-prefix state]
    C --> E[detect.py<br/>detector]
    P[watch.yml<br/>policy] --> E
    V[vrps.json<br/>RPKI VRP table] --> E
    D --> E
    E --> F[events.jsonl<br/>JSONL event log]
    E --> G[metrics.prom<br/>Prometheus textfile]
    E --> H[stdout report]
    G --> I[node_exporter<br/>textfile collector]
    I --> J[Prometheus]
    J --> K[Alertmanager<br/>examples/alertmanager-rules.yml]
```

## Pipeline

1. **Parse** (`ris.py`): one RIS Live JSON message expands to one `Update` per
   announced/withdrawn prefix. AS paths with a trailing AS_SET yield an
   unknown origin (`None`) and are never alarmed on origin checks.
2. **State** (`state.py`): every prefix keeps its current origin, AS path,
   announce/withdraw counters and a churn deque used for flap detection.
3. **Detect** (`detect.py`), in order per update:
   - flap: announce+withdraw count in the sliding window crosses the threshold
     (one alert per window per prefix);
   - RPKI: every announcement is validated against the VRP table (RFC 6811);
   - watch policy: an announcement of a watched prefix from an unexpected
     origin is `origin_change`; a foreign more-specific is `more_specific`.
4. **Export**: events go to a JSONL log and stdout; counters and per-prefix
   origin gauges go to a Prometheus textfile for node_exporter.

## Why a stream file as input

The detector is transport-agnostic: tests and demos replay recorded RIS
streams (`tests/fixtures/ris_stream.jsonl`), while `--live` subscribes to
`ris-live.ripe.net` over websocket (optional `live` extra, needs network
access and is not covered by the test suite).
