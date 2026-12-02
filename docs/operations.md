# Operations

## Watch policy (`watch.yml`)

List every prefix you own and the ASNs allowed to originate it. Everything
else seen originating it (or a more-specific of it) raises a critical event.

```yaml
flap_window_seconds: 900
flap_threshold: 6
rpki: true
prefixes:
  - prefix: 203.0.113.0/24
    expected_origins: [64496]
    description: "edge prefix"
```

- `ignored_peer_asns`: peers whose updates you do not trust for alarming
  (e.g. a route collector session you are debugging). They are still counted.
- Keep one origin per announced prefix; list every legitimate origin
  (anycast sites, DDoS-scrubbing providers that re-originate).

## RPKI VRP table

Export validated ROAs from any validator as JSON: a flat list or an object
with a `roas` key, entries shaped
`{"asn": 64496, "prefix": "203.0.113.0/24", "maxLength": 24}`
(`"asn": "AS64496"` also accepted). Refresh it on a schedule; ROA changes
are how your own new announcements stop being invalid.

## Metrics pipeline

```
bgpsentinel run ... --metrics /var/lib/node_exporter/bgpsentinel.prom
```

Point node_exporter's `--collector.textfile.directory` at that directory and
load `examples/alertmanager-rules.yml` into Prometheus.

## Event severities

| event type      | severity | meaning                                             |
|-----------------|----------|-----------------------------------------------------|
| `origin_change` | critical | watched prefix announced by an unexpected origin    |
| `more_specific` | critical | foreign more-specific of a watched prefix           |
| `roa_invalid`   | critical | announcement fails RPKI origin validation           |
| `flap`          | warning  | churn above threshold in the sliding window         |

## Exit codes

`run` exits 0 on a completed analysis, 2 on input errors (policy, stream,
VRP table). `validate` exits 1 when the checked route is RPKI-invalid, so it
can gate a change pipeline.

## Limitations

- Live mode (`--live`) depends on the RIPE RIS Live websocket and is not
  covered by the test suite; test it against your own collector feed first.
- The detector sees what the collector sees: a hijack invisible to RIS peers
  will not be detected. Use several peers for real deployments.
- Route-leak (valley-free) detection is intentionally not implemented: it
  needs an AS-relationship dataset, which is out of scope for a single file.
