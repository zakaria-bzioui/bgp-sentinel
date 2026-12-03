import pytest

from bgpsentinel.ris import RisParseError, parse_ris_line, parse_ris_stream


def test_parse_announce_multiple_prefixes():
    line = (
        '{"type":"ris_message","data":{"type":"UPDATE","timestamp":1700000000,'
        '"peer":"192.0.2.1","peer_asn":"8283",'
        '"announcements":[{"next_hop":"192.0.2.254",'
        '"prefixes":["203.0.113.0/24","203.0.113.128/25"]}],'
        '"path":[8283,1299,64496],"communities":[[8283,50]]}}'
    )
    updates = parse_ris_line(line)
    assert len(updates) == 2
    assert all(u.kind == "announce" for u in updates)
    assert updates[0].origin_asn == 64496
    assert updates[0].as_path == (8283, 1299, 64496)
    assert updates[0].peer_asn == 8283
    assert updates[0].communities == ("8283:50",)
    assert str(updates[1].prefix) == "203.0.113.128/25"


def test_parse_withdraw():
    line = '{"data":{"type":"UPDATE","timestamp":1700000001,"peer_asn":8283,"withdrawals":["192.0.2.0/24"]}}'
    (u,) = parse_ris_line(line)
    assert u.kind == "withdraw"
    assert u.origin_asn is None
    assert u.as_path == ()


def test_malformed_json_raises():
    with pytest.raises(RisParseError):
        parse_ris_line("{not json")


def test_missing_timestamp_raises():
    with pytest.raises(RisParseError):
        parse_ris_line('{"data":{"type":"UPDATE","peer_asn":8283,"withdrawals":["192.0.2.0/24"]}}')


def test_bad_prefix_raises():
    line = '{"data":{"type":"UPDATE","timestamp":1,"peer_asn":8283,"withdrawals":["999.0.0.0/8"]}}'
    with pytest.raises(RisParseError):
        parse_ris_line(line)


def test_as_set_origin_is_none():
    line = (
        '{"data":{"type":"UPDATE","timestamp":1,"peer_asn":8283,'
        '"announcements":[{"prefixes":["203.0.113.0/24"]}],"path":[8283,[64501,64502]]}}'
    )
    (u,) = parse_ris_line(line)
    assert u.origin_asn is None
    assert u.as_path == (8283, 64501, 64502)


def test_non_update_message_ignored():
    assert parse_ris_line('{"type":"ris_error","data":{"message":"x"}}') == []


def test_stream_skips_blank_lines():
    updates = parse_ris_stream(
        [
            "\n",
            '{"data":{"type":"UPDATE","timestamp":1,"peer_asn":1,"withdrawals":["192.0.2.0/24"]}}',
            "",
        ]
    )
    assert len(updates) == 1
