import pytest

from bgpsentinel.prefixes import covers, is_more_specific_of, normalize, parse


def test_parse_host_bits_tolerated():
    assert str(parse("203.0.113.7/24")) == "203.0.113.0/24"


def test_parse_invalid_raises():
    with pytest.raises(ValueError):
        parse("not-a-prefix")


def test_covers():
    assert covers(parse("203.0.113.0/24"), parse("203.0.113.0/25"))
    assert covers(parse("203.0.113.0/24"), parse("203.0.113.0/24"))
    assert not covers(parse("203.0.113.0/25"), parse("203.0.113.0/24"))
    assert not covers(parse("192.0.2.0/24"), parse("203.0.113.0/24"))


def test_covers_mixed_families_false():
    assert not covers(parse("2001:db8::/32"), parse("203.0.113.0/24"))
    assert not covers(parse("203.0.113.0/24"), parse("2001:db8::/48"))


def test_more_specific():
    assert is_more_specific_of(parse("203.0.113.0/25"), parse("203.0.113.0/24"))
    assert not is_more_specific_of(parse("203.0.113.0/24"), parse("203.0.113.0/24"))
    assert not is_more_specific_of(parse("203.0.113.0/24"), parse("192.0.2.0/24"))


def test_normalize():
    assert normalize("203.0.113.7/24") == "203.0.113.0/24"
