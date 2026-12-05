import struct

import pytest

from pcap_lite.decode import DnsError, decode_packet, parse_dns, read_name
from pcap_lite.generate import dns_message, encode_name, ethernet, ipv4, local_mac, udp


def hdr(qd=1, an=0, flags=0x0100):
    return struct.pack("!HHHHHH", 0x1234, flags, qd, an, 0, 0)


def test_query_parse():
    m = parse_dns(dns_message(7, "www.shop.example", 1))
    assert m.id == 7 and not m.qr and m.rd
    assert m.questions[0].name == "www.shop.example"
    assert m.questions[0].type_name == "A"
    assert m.issues == []


def test_response_with_compressed_answers():
    msg = dns_message(9, "docs.example", 1, response=True, answers=[(5, "edge.cdn.example"), (1, "198.51.100.7"), (28, "2001:db8::7")])
    m = parse_dns(msg)
    assert m.qr and m.ra and m.rcode_name == "NOERROR"
    assert [a.type_name for a in m.answers] == ["CNAME", "A", "AAAA"]
    assert all(a.name == "docs.example" for a in m.answers)  # owner via pointer 0xc00c
    assert [a.data for a in m.answers] == ["edge.cdn.example", "198.51.100.7", "2001:db8::7"]


def test_txt_and_mx_records():
    mx = b"\x00\x0a" + b"\xc0\x0c"
    msg = dns_message(1, "mail.example", 16, response=True, answers=[(16, "v=spf1 -all"), (15, mx)])
    m = parse_dns(msg)
    assert m.answers[0].data == "v=spf1 -all"
    assert m.answers[1].data == "10 mail.example"


def test_nxdomain_rcode():
    m = parse_dns(dns_message(1, "nope.example", 1, response=True, rcode=3))
    assert m.rcode == 3 and m.rcode_name == "NXDOMAIN" and m.answers == []


def test_pointer_to_later_suffix():
    # name at 12 = "a" + pointer to offset of "example" stored later in the question tail
    body = b"\x01a\xc0\x10" + b"\x07example\x00"
    name, after = read_name(hdr() + body, 12)
    assert name == "a.example"
    assert after == 16


def test_self_pointer_loop_detected():
    msg = hdr() + b"\xc0\x0c"
    with pytest.raises(DnsError) as e:
        read_name(msg, 12)
    assert e.value.code == "compression-loop"


def test_two_pointer_loop_detected():
    msg = hdr() + b"\x01a\xc0\x10" + b"\x01b\xc0\x0c"
    with pytest.raises(DnsError) as e:
        read_name(msg, 12)
    assert e.value.code == "compression-loop"


def test_loop_inside_message_reported_not_raised():
    msg = hdr() + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    m = parse_dns(msg)
    assert m.questions == [] and m.issues == ["compression-loop"]


def test_name_too_long():
    labels = b"".join(b"\x3f" + b"a" * 63 for _ in range(5)) + b"\x00"
    with pytest.raises(DnsError) as e:
        read_name(hdr() + labels, 12)
    assert e.value.code == "name-too-long"


def test_bad_label_type_and_truncation():
    with pytest.raises(DnsError) as e:
        read_name(hdr() + b"\x40abc", 12)
    assert e.value.code == "bad-label-type"
    with pytest.raises(DnsError) as e:
        read_name(hdr() + b"\x05ab", 12)
    assert e.value.code == "label-truncated"
    with pytest.raises(DnsError):
        read_name(hdr() + b"\xc0", 12)


def test_rdata_truncated_reported():
    msg = dns_message(1, "x.example", 1, response=True, answers=[(1, "198.51.100.1")])
    m = parse_dns(msg[:-2])
    assert m.issues == ["rdata-truncated"]


def test_encode_name_limits():
    assert encode_name("a.example") == b"\x01a\x07example\x00"
    with pytest.raises(ValueError):
        encode_name("a" * 64 + ".example")


def test_dns_via_decode_packet():
    a, r = "192.0.2.10", "192.0.2.53"
    frame = ethernet(local_mac(r), local_mac(a), 0x0800, ipv4(a, r, 17, udp(a, r, 40000, 53, dns_message(3, "news.example", 28))))
    d = decode_packet(frame)
    assert d.dns is not None and d.dns.questions[0].type_name == "AAAA"
    assert "DNS query AAAA news.example" in d.summary()


def test_short_dns_payload():
    a, r = "192.0.2.10", "192.0.2.53"
    d = decode_packet(ethernet(local_mac(r), local_mac(a), 0x0800, ipv4(a, r, 17, udp(a, r, 40000, 53, b"\x00\x01"))))
    assert d.dns is None and "dns-truncated" in d.issues
