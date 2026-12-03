import re
from pathlib import Path

from bgpsentinel.detect import Detector
from bgpsentinel.metrics import render_metrics
from bgpsentinel.policy import load_policy
from bgpsentinel.ris import parse_ris_stream
from bgpsentinel.rpki import load_vrps

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


def render():
    det = Detector(load_policy(ROOT / "examples" / "watch.yml"), load_vrps(FIXTURES / "vrps.json"))
    events = det.run(parse_ris_stream((FIXTURES / "ris_stream.jsonl").read_text().splitlines()))
    return render_metrics(det, events)


def test_counters_present():
    text = render()
    assert "bgpsentinel_updates_total 14" in text
    assert "bgpsentinel_announcements_total 10" in text
    assert "bgpsentinel_withdrawals_total 4" in text
    assert "bgpsentinel_roa_invalid_total 2" in text
    assert 'bgpsentinel_events_total{type="origin_change"} 1' in text
    assert 'bgpsentinel_events_total{type="roa_invalid"} 2' in text
    assert 'bgpsentinel_events_total{type="flap"} 1' in text
    assert 'bgpsentinel_events_by_severity{severity="critical"} 4' in text
    assert 'bgpsentinel_events_by_severity{severity="warning"} 1' in text


def test_origin_gauge():
    text = render()
    assert 'bgpsentinel_prefix_origin_asn{prefix="203.0.113.0/24"} 64496' in text


def test_format_parseable():
    for line in render().splitlines():
        if line.startswith("#"):
            continue
        assert re.fullmatch(r'[a-z_]+(\{[a-z_]+="[^"]*"(,[a-z_]+="[^"]*")*\})? [0-9]+', line), line
