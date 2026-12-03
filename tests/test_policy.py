from pathlib import Path

import pytest

from bgpsentinel.policy import PolicyError, load_policy

EXAMPLE = Path(__file__).parent.parent / "examples" / "watch.yml"


def test_load_example():
    policy = load_policy(EXAMPLE)
    assert len(policy.prefixes) == 2
    assert policy.prefixes[0].expected_origins == (64496,)
    assert policy.rpki is True
    assert policy.flap_window_seconds == 900
    assert policy.flap_threshold == 6


def test_duplicate_prefix_rejected(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text(
        "prefixes:\n"
        "  - prefix: 203.0.113.0/24\n"
        "    expected_origins: [64496]\n"
        "  - prefix: 203.0.113.7/24\n"
        "    expected_origins: [64496]\n"
    )
    with pytest.raises(PolicyError):
        load_policy(p)


def test_empty_prefixes_rejected(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text("prefixes: []\n")
    with pytest.raises(PolicyError):
        load_policy(p)


def test_missing_origins_rejected(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text("prefixes:\n  - prefix: 203.0.113.0/24\n")
    with pytest.raises(PolicyError):
        load_policy(p)


def test_bad_flap_settings_rejected(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text(
        "flap_threshold: 1\nprefixes:\n  - prefix: 203.0.113.0/24\n    expected_origins: [64496]\n"
    )
    with pytest.raises(PolicyError):
        load_policy(p)
