"""Malformed and truncated input must never raise."""

import random

import pytest

from pcap_lite.analysis import analyze_bytes
from pcap_lite.decode import decode_packet, parse_dns
from pcap_lite.generate import dns_message, pcapng_section, write_pcap, write_pcapng
from pcap_lite.reader import read_capture
from pcap_lite.scenarios import build


@pytest.fixture(scope="module")
def corpus():
    recs = build("cleartext", 0, with_background=False).records[:20] + build("tls_tld", 0, with_background=False).records[:8]
    return {
        "pcap-le": write_pcap(recs, "<"),
        "pcap-be-ns": write_pcap(recs, ">", True),
        "pcapng-le": write_pcapng(recs, "<"),
        "pcapng-be-spb": write_pcapng(recs, ">", use_spb=True),
        "pcapng-2sec": pcapng_section(recs[:10], "<") + pcapng_section(recs[10:], ">", 9),
    }


@pytest.mark.parametrize("name", ["pcap-le", "pcap-be-ns", "pcapng-le", "pcapng-be-spb", "pcapng-2sec"])
def test_random_byte_corruption(corpus, name):
    rng = random.Random(name)
    base = corpus[name]
    for _ in range(150):
        b = bytearray(base)
        for _ in range(rng.randint(1, 12)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        a = analyze_bytes(bytes(b))
        for i in a.capture.issues:
            assert 0 <= i.offset <= len(b)


@pytest.mark.parametrize("name", ["pcap-le", "pcapng-le"])
def test_every_truncation_point(corpus, name):
    base = corpus[name]
    for cut in range(0, len(base), 7):
        cap = read_capture(base[:cut])
        if cut < len(base):
            assert cap.issues or len(cap.packets) <= len(read_capture(base).packets)


def test_random_garbage_files():
    rng = random.Random(1)
    heads = [b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a", b""]
    for _ in range(300):
        data = rng.choice(heads) + bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 300)))
        analyze_bytes(data)


def test_decoder_on_random_frames():
    rng = random.Random(2)
    for _ in range(2000):
        frame = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 120)))
        if rng.random() < 0.5 and len(frame) > 14:
            frame = frame[:12] + rng.choice([b"\x08\x00", b"\x86\xdd", b"\x81\x00", b"\x08\x06"]) + frame[14:]
        decode_packet(frame)
        decode_packet(frame, 101)


def test_dns_parser_on_mutations():
    rng = random.Random(3)
    base = dns_message(1, "www.shop.example", 1, response=True, answers=[(5, "a.cdn.example"), (1, "198.51.100.1"), (16, "hello")])
    for _ in range(1500):
        b = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        parse_dns(bytes(b[: rng.randint(0, len(b))]))
