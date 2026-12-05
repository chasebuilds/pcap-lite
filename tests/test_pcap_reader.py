import struct

import pytest

from pcap_lite.generate import Record, write_pcap
from pcap_lite.reader import read_capture, read_file


@pytest.mark.parametrize("order,nano", [("<", False), (">", False), ("<", True), (">", True)])
def test_pcap_variants_roundtrip(records, order, nano):
    cap = read_capture(write_pcap(records, order, nano))
    assert cap.format == "pcap"
    assert cap.byte_order == ("little" if order == "<" else "big")
    assert cap.ts_precision == ("ns" if nano else "us")
    assert cap.version == "2.4"
    assert cap.issues == []
    assert len(cap.packets) == len(records)
    assert [p.data for p in cap.packets] == [r.data for r in records]
    for p, r in zip(cap.packets, records, strict=True):
        want = r.ts_ns if nano else r.ts_ns // 1000 * 1000
        assert p.ts_ns == want


def test_nanosecond_precision_preserved():
    recs = [Record(1_700_000_000_123_456_789, b"\x00" * 20)]
    assert read_capture(write_pcap(recs, "<", True)).packets[0].ts_ns == 1_700_000_000_123_456_789
    assert read_capture(write_pcap(recs, "<", False)).packets[0].ts_ns == 1_700_000_000_123_456_000


def test_snaplen_truncation_flags_packets(records):
    cap = read_capture(write_pcap(records, "<", snaplen=60))
    assert cap.snaplen == 60
    assert all(p.caplen <= 60 for p in cap.packets)
    long = [p for p in cap.packets if p.truncated]
    assert long and all(p.origlen > p.caplen for p in long)
    assert cap.summary()["truncated_packets"] == len(long)


def test_linktype_read(records):
    cap = read_capture(write_pcap(records, "<", linktype=101))
    assert cap.linktypes == [101]


def test_empty_and_tiny_files():
    assert read_capture(b"").issues[0].code == "too-short"
    assert read_capture(b"\xd4\xc3").format == "unknown"


def test_bad_magic():
    cap = read_capture(b"GIF89a" + b"\x00" * 40)
    assert not cap.ok
    assert cap.issues[0].code == "bad-magic"


def test_truncated_global_header():
    cap = read_capture(b"\xd4\xc3\xb2\xa1" + b"\x02\x00\x04\x00")
    assert cap.issues[0].code == "truncated-header"
    assert cap.packets == []


def test_truncated_record_header(records):
    data = write_pcap(records[:2], "<") + b"\x01\x02\x03"
    cap = read_capture(data)
    assert len(cap.packets) == 2
    assert cap.issues[-1].code == "truncated-record-header"
    assert cap.issues[-1].offset == len(data) - 3


def test_truncated_record_data_keeps_partial(records):
    data = write_pcap(records[:2], "<")[:-5]
    cap = read_capture(data)
    assert cap.issues[-1].code == "truncated-record-data"
    assert len(cap.packets) == 2
    assert cap.packets[-1].caplen == len(records[1].data) - 5


def test_implausible_caplen_stops():
    hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 0, 1)
    rec = struct.pack("<IIII", 1, 0, 1 << 30, 1 << 30)
    cap = read_capture(hdr + rec + b"\x00" * 64)
    assert cap.issues[0].code == "caplen-implausible"
    assert cap.packets == []


def test_caplen_over_snaplen_is_reported_not_fatal():
    hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 16, 1)
    rec = struct.pack("<IIII", 1, 0, 20, 20) + b"\x00" * 20
    cap = read_capture(hdr + rec)
    assert [i.code for i in cap.issues] == ["caplen-exceeds-snaplen"]
    assert len(cap.packets) == 1


def test_bad_fraction_reported():
    hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 0, 1)
    rec = struct.pack("<IIII", 1, 2_000_000, 4, 4) + b"abcd"
    cap = read_capture(hdr + rec)
    assert cap.issues[0].code == "bad-timestamp-fraction"


def test_max_packets(records):
    cap = read_capture(write_pcap(records, "<"), max_packets=3)
    assert len(cap.packets) == 3


def test_read_file(tmp_path, records):
    p = tmp_path / "x.pcap"
    p.write_bytes(write_pcap(records))
    assert len(read_file(p).packets) == len(records)
