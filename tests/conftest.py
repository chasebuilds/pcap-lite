from __future__ import annotations

import pytest

from pcap_lite.generate import Record, Traffic, client_hello


def small_records() -> list[Record]:
    tr = Traffic(seed=1)
    tr.dns(0.0, "192.0.2.10", "192.0.2.53", "www.shop.example", "A", answers=[(1, "198.51.100.20")])
    tr.tcp_session(0.1, "192.0.2.10", "198.51.100.20", 443, [("c", client_hello("www.shop.example", ["h2"])), ("s", b"\x17\x03\x03\x00\x02ok")])
    tr.ping(1.0, "2001:db8:1::10", "2001:db8:2::20")
    tr.arp(2.0, "192.0.2.10", "192.0.2.1")
    return tr.sorted_records()


@pytest.fixture
def records() -> list[Record]:
    return small_records()
