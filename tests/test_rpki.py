from pathlib import Path

import pytest

from bgpsentinel.prefixes import parse
from bgpsentinel.rpki import RoaState, load_vrps, validate

VRPS = Path(__file__).parent / "fixtures" / "vrps.json"


@pytest.fixture
def vrps():
    return load_vrps(VRPS)


def test_valid(vrps):
    state, vrp = validate(parse("203.0.113.0/24"), 64496, vrps)
    assert state is RoaState.VALID
    assert vrp is not None and vrp.asn == 64496


def test_invalid_asn(vrps):
    state, vrp = validate(parse("198.51.100.0/24"), 64501, vrps)
    assert state is RoaState.INVALID
    assert vrp is not None and vrp.asn == 64500


def test_invalid_maxlength_exceeded(vrps):
    # 64512 may announce 192.0.2.0/24 up to /25; from 64497 a /25 is invalid
    state, _ = validate(parse("192.0.2.0/25"), 64497, vrps)
    assert state is RoaState.INVALID


def test_maxlength_exceeded_not_found(vrps):
    # a /26 of 192.0.2.0/24 exceeds every VRP's maxLength: nothing covers it
    state, _ = validate(parse("192.0.2.0/26"), 64512, vrps)
    assert state is RoaState.NOT_FOUND


def test_not_found(vrps):
    state, vrp = validate(parse("10.0.0.0/8"), 64496, vrps)
    assert state is RoaState.NOT_FOUND
    assert vrp is None


def test_multiple_vrps_any_match_valid(vrps):
    # 192.0.2.0/24 is covered by VRPs for 64497 and 64512: both are valid origins
    assert validate(parse("192.0.2.0/24"), 64497, vrps)[0] is RoaState.VALID
    assert validate(parse("192.0.2.0/24"), 64512, vrps)[0] is RoaState.VALID


def test_validator_export_shape(tmp_path):
    p = tmp_path / "export.json"
    p.write_text('{"roas":[{"asn":"AS64496","prefix":"203.0.113.0/24","maxLength":24}]}')
    vrps = load_vrps(p)
    assert len(vrps) == 1
    assert vrps[0].asn == 64496


def test_bad_entry_raises(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('[{"asn": 64496}]')
    with pytest.raises(ValueError):
        load_vrps(p)
