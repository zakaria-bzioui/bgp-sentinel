from bgpsentinel.events import Event, EventLog, Severity, read_events


def make(i):
    return Event(
        ts=i, type="flap", severity=Severity.WARNING, prefix="192.0.2.0/24", detail=f"event {i}"
    )


def test_roundtrip(tmp_path):
    path = tmp_path / "events.jsonl"
    log = EventLog(path)
    for i in range(3):
        log.record(make(i))
    events = read_events(path)
    assert len(events) == 3
    assert events[0].detail == "event 0"
    assert events[0].severity is Severity.WARNING


def test_limit(tmp_path):
    path = tmp_path / "events.jsonl"
    log = EventLog(path)
    for i in range(10):
        log.record(make(i))
    events = read_events(path, limit=2)
    assert [e.ts for e in events] == [8, 9]


def test_missing_file():
    assert read_events("/nonexistent/events.jsonl") == []


def test_event_line_format():
    e = Event(
        ts=1,
        type="origin_change",
        severity=Severity.CRITICAL,
        prefix="203.0.113.0/24",
        detail="origin changed",
        origin_asn=64599,
    )
    assert e.line() == "[CRITICAL] origin_change: 203.0.113.0/24 from AS64599 - origin changed"
