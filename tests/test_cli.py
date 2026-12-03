from pathlib import Path

from bgpsentinel.cli import main

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
POLICY = ROOT / "examples" / "watch.yml"
STREAM = FIXTURES / "ris_stream.jsonl"
VRPS = FIXTURES / "vrps.json"


def test_run_end_to_end(tmp_path, capsys):
    store = tmp_path / "store"
    rc = main(
        [
            "run",
            "--policy",
            str(POLICY),
            "--stream",
            str(STREAM),
            "--vrps",
            str(VRPS),
            "--store",
            str(store),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Events raised     : 5" in out
    assert "origin_change" in out
    lines = (store / "events.jsonl").read_text().strip().splitlines()
    assert len(lines) == 5
    prom = (store / "metrics.prom").read_text()
    assert "bgpsentinel_updates_total 14" in prom


def test_run_bad_policy(tmp_path, capsys):
    rc = main(
        ["run", "--policy", "/nonexistent.yml", "--stream", str(STREAM), "--store", str(tmp_path)]
    )
    assert rc == 2
    assert "policy error" in capsys.readouterr().err


def test_run_bad_stream(tmp_path, capsys):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{nope\n")
    rc = main(["run", "--policy", str(POLICY), "--stream", str(bad), "--store", str(tmp_path)])
    assert rc == 2
    assert "stream error" in capsys.readouterr().err


def test_validate_valid(capsys):
    rc = main(["validate", "--vrps", str(VRPS), "--prefix", "203.0.113.0/24", "--asn", "64496"])
    assert rc == 0
    assert "VALID" in capsys.readouterr().out


def test_validate_invalid_exit_1(capsys):
    rc = main(["validate", "--vrps", str(VRPS), "--prefix", "198.51.100.0/24", "--asn", "64501"])
    assert rc == 1
    assert "INVALID" in capsys.readouterr().out


def test_events_and_report(tmp_path, capsys):
    main(
        [
            "run",
            "--policy",
            str(POLICY),
            "--stream",
            str(STREAM),
            "--vrps",
            str(VRPS),
            "--store",
            str(tmp_path),
        ]
    )
    capsys.readouterr()
    rc = main(["events", "--store", str(tmp_path), "--limit", "2"])
    assert rc == 0
    assert len(capsys.readouterr().out.strip().splitlines()) == 2
    rc = main(["report", "--store", str(tmp_path)])
    assert rc == 0
    assert "5 event(s)" in capsys.readouterr().out
