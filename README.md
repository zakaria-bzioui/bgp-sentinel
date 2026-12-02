# BGP Sentinel

BGP prefix monitoring toolkit: hijack and more-specific detection, RPKI
route origin validation (RFC 6811), flap tracking, and Prometheus metrics.

Point it at a RIPE RIS Live feed (or a recorded stream), tell it which
prefixes are yours and who may originate them, and it raises an event the
moment someone else announces your address space.

[![CI](https://github.com/zakaria-bzioui/bgp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/zakaria-bzioui/bgp-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## What it detects

| event           | severity | trigger                                                        |
|-----------------|----------|----------------------------------------------------------------|
| `origin_change` | critical | your prefix announced by an ASN you did not allow              |
| `more_specific` | critical | a foreign more-specific of your prefix (e.g. your /24 as a /25)|
| `roa_invalid`   | critical | any announcement failing RPKI origin validation                |
| `flap`          | warning  | announce/withdraw churn above threshold in a sliding window    |

## Quick start

```bash
pip install -e .[dev]
make demo
```

The demo replays a recorded RIS stream containing a hijack of your prefix,
a foreign more-specific, an RPKI-invalid announcement and a flapping
prefix:

```
BGP Sentinel collection summary
===============================
Updates processed : 14 (10 announcements, 4 withdrawals)
Prefixes tracked  : 4
RPKI invalid      : 2
Events raised     : 5

Events:
  [CRITICAL] roa_invalid: 198.51.100.0/24 from AS64501 - RPKI invalid: ROA covers 198.51.100.0/24 maxLength 24 for AS64500
  [CRITICAL] roa_invalid: 203.0.113.0/24 from AS64599 - RPKI invalid: ROA covers 203.0.113.0/24 maxLength 24 for AS64496
  [CRITICAL] origin_change: 203.0.113.0/24 from AS64599 - origin changed for watched 203.0.113.0/24
  [CRITICAL] more_specific: 203.0.113.0/25 from AS64599 - more-specific of watched 203.0.113.0/24
  [WARNING] flap: 192.0.2.0/24 from AS64497 - 6 announce/withdraw events in 900s
```

## Usage

```bash
# analyze a recorded RIS stream and write events.jsonl + metrics.prom
bgpsentinel run --policy watch.yml --stream ris_stream.jsonl --vrps vrps.json --store store

# stream live from RIPE RIS (pip install bgp-sentinel[live])
bgpsentinel run --policy watch.yml --vrps vrps.json --store store --live

# inspect what was raised
bgpsentinel events --store store --limit 10
bgpsentinel report --store store

# pre-flight check: is this announcement RPKI-valid? (exits 1 if invalid)
bgpsentinel validate --vrps vrps.json --prefix 203.0.113.0/24 --asn 64496
```

The watch policy (`examples/watch.yml`):

```yaml
flap_window_seconds: 900
flap_threshold: 6
rpki: true
prefixes:
  - prefix: 203.0.113.0/24        # replace with your own prefix
    expected_origins: [64496]     # your ASN(s)
    description: "edge prefix"
```

## Metrics

`bgpsentinel run` writes a Prometheus textfile
(`--metrics /var/lib/node_exporter/bgpsentinel.prom`):

- `bgpsentinel_updates_total` / `announcements_total` / `withdrawals_total`
- `bgpsentinel_roa_invalid_total`
- `bgpsentinel_events_total{type=...}` and `..._by_severity{severity=...}`
- `bgpsentinel_prefix_origin_asn{prefix=...}` (current origin per prefix)

Scrape it with node_exporter's textfile collector and load
`examples/alertmanager-rules.yml` for ready-made alerts.

## Docker

```bash
docker build -t bgp-sentinel .
docker run -v "$PWD/examples:/pol:ro" -v "$PWD/stream.jsonl:/stream.jsonl:ro" \
  bgp-sentinel run --policy /pol/watch.yml --stream /stream.jsonl \
  --vrps /pol/vrps.json --store /data
```

## Development

```bash
make install   # editable install with dev deps
make test      # 53 tests, no network needed (fixtures included)
make lint      # ruff check + format
```

All prefixes and ASNs in the fixtures are documentation ranges
(RFC 5737 / RFC 5398). The live websocket mode is not covered by the test
suite: replay a recorded stream against your own policy before relying on it.

## Documentation

- [Architecture](docs/architecture.md) — pipeline, detection order, design choices
- [Operations](docs/operations.md) — policy tuning, VRP exports, alert wiring, limitations

## License

MIT
