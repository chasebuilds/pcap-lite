import struct

import pytest

from pcap_lite.generate import Record, _block, _opt, pcapng_section, write_pcapng
from pcap_lite.reader import read_capture, ticks_to_ns


@pytest.mark.parametrize("order", ["<", ">"])
def test_pcapng_both_endians(records, order):
    cap = read_capture(write_pcapng(records, order))
    assert cap.format == "pcapng"
    assert cap.byte_order == ("little" if order == "<" else "big")
    assert cap.issues == []
    assert cap.sections == 1
    assert cap.interfaces[0].name == "eth0"
    assert [p.data for p in cap.packets] == [r.data for r in records]
    assert [p.ts_ns // 1000 for p in cap.packets] == [r.ts_ns // 1000 for r in records]


@pytest.mark.parametrize("tsresol,label", [(6, "us"), (9, "ns"), (3, "ms"), (0x80 | 10, "2^-10"), (0x80 | 20, "2^-20")])
def test_if_tsresol(tsresol, label):
    recs = [Record(1_767_225_600_500_000_000, b"\x00" * 14)]
    cap = read_capture(write_pcapng(recs, "<", tsresol))
    assert cap.ts_precision == label
    # resolution never loses more than one tick
    tick_ns = 1e9 / (2 ** (tsresol & 0x7F) if tsresol & 0x80 else 10**tsresol)
    assert abs(cap.packets[0].ts_ns - recs[0].ts_ns) <= tick_ns


def test_ticks_to_ns():
    assert ticks_to_ns(5, 6) == 5000
    assert ticks_to_ns(5, 9) == 5
    assert ticks_to_ns(1024, 0x80 | 10) == 1_000_000_000
    assert ticks_to_ns(10**12, 12) == 10**9


def test_simple_packet_blocks(records):
    cap = read_capture(write_pcapng(records, ">", use_spb=True))
    assert len(cap.packets) == len(records)
    assert all(not p.has_ts for p in cap.packets)
    assert cap.packets[0].data == records[0].data


def test_spb_respects_snaplen(records):
    cap = read_capture(write_pcapng(records, "<", snaplen=40, use_spb=True))
    assert all(p.caplen <= 40 for p in cap.packets)
    assert any(p.truncated for p in cap.packets)


def test_unknown_block_skipped(records):
    cap = read_capture(write_pcapng(records, "<", unknown_block=True))
    assert cap.issues == []
    assert cap.skipped_blocks == {0x0BAD0001: 1}
    assert len(cap.packets) == len(records)


def test_multiple_sections_mixed_endianness(records):
    data = pcapng_section(records[:3], "<", 6) + pcapng_section(records[3:], ">", 9)
    cap = read_capture(data)
    assert cap.sections == 2
    assert cap.byte_order == "mixed"
    assert len(cap.interfaces) == 2
    assert len(cap.packets) == len(records)
    assert {p.interface for p in cap.packets} == {0, 1}
    assert cap.ts_precision == "ns,us"


def test_bad_byte_order_magic():
    shb = _block("<", 0x0A0D0D0A, struct.pack("<IHHq", 0xDEADBEEF, 1, 0, -1))
    cap = read_capture(shb)
    assert cap.issues[0].code == "bad-byte-order-magic"
    assert cap.issues[0].offset == 8


def test_truncated_shb():
    assert read_capture(b"\x0a\x0d\x0d\x0a" + b"\x00" * 16).issues[0].code == "truncated-shb"


def test_block_length_mismatch(records):
    data = bytearray(write_pcapng(records[:1], "<"))
    data[-4:] = struct.pack("<I", 999)
    cap = read_capture(bytes(data))
    assert cap.issues[-1].code == "block-length-mismatch"


def test_bad_block_length(records):
    data = bytearray(write_pcapng(records[:1], "<"))
    shb_len = struct.unpack_from("<I", data, 4)[0]
    data[shb_len + 4 : shb_len + 8] = struct.pack("<I", 13)
    cap = read_capture(bytes(data))
    assert cap.issues[-1].code == "bad-block-length"


def test_truncated_block(records):
    data = write_pcapng(records, "<")
    cap = read_capture(data[:-10])
    assert cap.issues[-1].code == "truncated-block"
    assert len(cap.packets) == len(records) - 1


def test_epb_unknown_interface(records):
    e = "<"
    shb = _block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    epb = _block(e, 6, struct.pack(e + "IIIII", 3, 0, 0, 4, 4) + b"abcd")
    cap = read_capture(shb + epb)
    assert cap.issues[0].code == "unknown-interface"
    assert cap.packets == []


def test_epb_caplen_overflow_clamped():
    e = "<"
    shb = _block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(e, 1, struct.pack(e + "HHI", 1, 0, 0))
    epb = _block(e, 6, struct.pack(e + "IIIII", 0, 0, 0, 500, 500) + b"abcd")
    cap = read_capture(shb + idb + epb)
    assert cap.issues[0].code == "epb-caplen-overflow"
    assert cap.packets[0].data == b"abcd"


def test_options_without_endofopt_and_overrun():
    e = ">"
    shb = _block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb_ok = _block(e, 1, struct.pack(e + "HHI", 1, 0, 0) + _opt(e, 9, b"\x09"))
    idb_bad = _block(e, 1, struct.pack(e + "HHI", 1, 0, 0) + struct.pack(e + "HH", 2, 200) + b"eth1")
    cap = read_capture(shb + idb_ok + idb_bad)
    assert cap.interfaces[0].tsresol == 9
    assert [i.code for i in cap.issues] == ["malformed-options"]


def test_unsupported_major_version():
    e = "<"
    shb = _block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 2, 0, -1))
    assert read_capture(shb).issues[0].code == "unsupported-version"
