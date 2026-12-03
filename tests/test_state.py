from bgpsentinel.prefixes import parse
from bgpsentinel.ris import Update
from bgpsentinel.state import StateTable


def upd(kind, ts, prefix="203.0.113.0/24", origin=64496):
    return Update(
        kind,
        parse(prefix),
        ts,
        8283,
        (8283, origin) if kind == "announce" else (),
        origin if kind == "announce" else None,
    )


def test_counters():
    st = StateTable()
    st.record(upd("announce", 1))
    st.record(upd("announce", 2))
    st.record(upd("withdraw", 3))
    s = st.get(parse("203.0.113.0/24"))
    assert s.announcements == 2
    assert s.withdrawals == 1
    assert s.first_seen == 1
    assert s.last_seen == 3
    assert s.origin_asn == 64496


def test_churn_window_prunes_old():
    st = StateTable()
    for ts in (1, 2, 3, 1000):
        st.record(upd("announce", ts))
    s = st.get(parse("203.0.113.0/24"))
    assert s.churn_in_window(1000, 900) == 1  # ts 1,2,3 fall outside the window


def test_multiple_prefixes_sorted():
    st = StateTable()
    st.record(upd("announce", 1, "203.0.113.0/24"))
    st.record(upd("announce", 1, "192.0.2.0/24"))
    st.record(upd("announce", 1, "2001:db8::/48", origin=64496))
    assert len(st) == 3
    names = [str(s.prefix) for s in st.all()]
    assert names == ["192.0.2.0/24", "203.0.113.0/24", "2001:db8::/48"]
