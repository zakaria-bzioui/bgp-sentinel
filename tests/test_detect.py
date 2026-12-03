from pathlib import Path

from bgpsentinel.detect import Detector
from bgpsentinel.events import EventLog
from bgpsentinel.policy import load_policy
from bgpsentinel.prefixes import parse
from bgpsentinel.ris import Update, parse_ris_stream
from bgpsentinel.rpki import load_vrps

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture_updates():
    return parse_ris_stream((FIXTURES / "ris_stream.jsonl").read_text().splitlines())


def make_detector(policy_path=ROOT / "examples" / "watch.yml"):
    return Detector(load_policy(policy_path), load_vrps(FIXTURES / "vrps.json"))


def test_fixture_stream_events():
    det = make_detector()
    events = det.run(load_fixture_updates())
    types = sorted(e.type for e in events)
    assert types == ["flap", "more_specific", "origin_change", "roa_invalid", "roa_invalid"]
    assert det.updates_seen == 14
    assert det.announcements == 10
    assert det.withdrawals == 4
    assert det.roa_invalid == 2


def test_origin_change_fields():
    det = make_detector()
    events = det.run(load_fixture_updates())
    oc = next(e for e in events if e.type == "origin_change")
    assert oc.prefix == "203.0.113.0/24"
    assert oc.origin_asn == 64599
    assert oc.expected_asns == (64496,)
    assert oc.severity.value == "critical"


def test_more_specific_fields():
    det = make_detector()
    events = det.run(load_fixture_updates())
    ms = next(e for e in events if e.type == "more_specific")
    assert ms.prefix == "203.0.113.0/25"
    assert "203.0.113.0/24" in ms.detail


def test_expected_origin_no_event():
    det = make_detector()
    upd = Update("announce", parse("203.0.113.0/24"), 1, 8283, (8283, 1299, 64496), 64496)
    assert det.process(upd) == []


def test_unrelated_prefix_no_event():
    det = make_detector()
    upd = Update("announce", parse("198.51.100.0/24"), 1, 8283, (8283, 1299, 64500), 64500)
    assert det.process(upd) == []


def test_flap_below_threshold_no_event():
    det = make_detector()
    for i in range(4):
        kind = "announce" if i % 2 == 0 else "withdraw"
        upd = Update(
            kind,
            parse("192.0.2.0/24"),
            1000 + i * 60,
            8283,
            (8283, 64497),
            64497 if kind == "announce" else None,
        )
        events = det.process(upd)
    assert all(e.type != "flap" for e in events)


def test_flap_suppressed_within_window():
    det = make_detector()
    flaps = 0
    for i in range(12):
        kind = "announce" if i % 2 == 0 else "withdraw"
        upd = Update(
            kind,
            parse("192.0.2.0/24"),
            1000 + i * 30,
            8283,
            (8283, 64497),
            64497 if kind == "announce" else None,
        )
        flaps += sum(1 for e in det.process(upd) if e.type == "flap")
    assert flaps == 1  # second flap alert is suppressed while still inside the window


def test_ignored_peer_asn(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text(
        "ignored_peer_asns: [8283]\n"
        "prefixes:\n  - prefix: 203.0.113.0/24\n    expected_origins: [64496]\n"
    )
    det = Detector(load_policy(p), load_vrps(FIXTURES / "vrps.json"))
    events = det.run(load_fixture_updates())
    assert events == []
    assert det.updates_seen == 14  # still counted, just not alarmed on


def test_as_set_origin_no_watch_event():
    det = make_detector()
    upd = Update("announce", parse("203.0.113.0/24"), 1, 8283, (8283, 64501, 64502), None)
    assert det.process(upd) == []


def test_event_log_written(tmp_path):
    det = make_detector()
    log = EventLog(tmp_path / "events.jsonl")
    det.run(load_fixture_updates(), log)
    lines = (tmp_path / "events.jsonl").read_text().strip().splitlines()
    assert len(lines) == 5
