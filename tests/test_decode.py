import struct

from pcap_lite.decode import (
    LINKTYPE_RAW,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    decode_packet,
    inet_checksum,
    parse_tcp_options,
    tcp_flag_str,
)
from pcap_lite.generate import (
    arp_request,
    ethernet,
    icmp_echo,
    ipv4,
    ipv6,
    local_mac,
    tcp,
    tcp_options,
    udp,
)

A, B = "192.0.2.10", "198.51.100.20"
M1, M2 = local_mac("a"), local_mac("b")


def eth4(l4: bytes, proto: int, **kw) -> bytes:
    return ethernet(M2, M1, 0x0800, ipv4(A, B, proto, l4, **kw))


def test_local_mac_is_locally_administered_unicast():
    for s in ("a", "b", "192.0.2.1", "2001:db8::1"):
        m = local_mac(s)
        assert m[0] & 0x02 and not m[0] & 0x01


def test_ethernet_fields():
    d = decode_packet(eth4(udp(A, B, 1000, 2000, b"hi"), 17))
    assert d.eth_src == ":".join(f"{x:02x}" for x in M1)
    assert d.ethertype == 0x0800
    assert d.vlans == []


def test_vlan_and_qinq():
    frame = ethernet(M2, M1, 0x0800, ipv4(A, B, 17, udp(A, B, 1, 2, b"")), vlans=(100, 20))
    d = decode_packet(frame)
    assert d.vlans == [100, 20]
    assert d.src == A and d.l4 == "UDP"


def test_vlan_truncated():
    d = decode_packet(M2 + M1 + b"\x81\x00\x00")
    assert "vlan-truncated" in d.issues


def test_arp():
    d = decode_packet(ethernet(b"\xff" * 6, M1, 0x0806, arp_request(M1, A, "192.0.2.1")))
    assert d.l4 == "ARP"
    assert d.arp["spa"] == A and d.arp["tpa"] == "192.0.2.1" and d.arp["op"] == 1
    assert "who-has 192.0.2.1" in d.summary()


def test_ipv4_checksum_valid_and_invalid():
    good = ipv4(A, B, 17, udp(A, B, 1, 2, b"x"))
    assert inet_checksum(good[:20]) == 0
    assert decode_packet(ethernet(M2, M1, 0x0800, good)).ip_checksum_ok is True
    bad = ipv4(A, B, 17, udp(A, B, 1, 2, b"x"), bad_checksum=True)
    d = decode_packet(ethernet(M2, M1, 0x0800, bad))
    assert d.ip_checksum_ok is False
    assert "bad IP checksum" in d.summary()


def test_inet_checksum_known_vector():
    # RFC 1071 example words 0x0001 0xf203 0xf4f5 0xf6f7 sum to 0xddf2; checksum is the complement.
    assert inet_checksum(bytes.fromhex("0001f203f4f5f6f7")) == (~0xDDF2) & 0xFFFF


def test_ipv4_options_ihl():
    pkt = ipv4(A, B, 17, udp(A, B, 5, 6, b"opt"), options=b"\x01\x01\x01\x00")
    d = decode_packet(ethernet(M2, M1, 0x0800, pkt))
    assert d.ip_checksum_ok and d.sport == 5 and d.payload == b"opt"


def test_ipv4_fragments_flagged():
    first = decode_packet(eth4(udp(A, B, 1, 2, b"x" * 16), 17, flags_frag=0x2000))
    assert first.fragment and first.sport == 1
    later = decode_packet(eth4(b"y" * 16, 17, flags_frag=0x0002))
    assert later.fragment and later.sport is None
    assert "(fragment)" in later.summary()


def test_ipv4_bad_ihl_and_version():
    pkt = bytearray(ipv4(A, B, 17, b""))
    pkt[0] = 0x43
    assert "ipv4-bad-ihl" in decode_packet(ethernet(M2, M1, 0x0800, bytes(pkt))).issues
    pkt[0] = 0x55
    assert "ipv4-bad-version" in decode_packet(ethernet(M2, M1, 0x0800, bytes(pkt))).issues


def test_ipv6_with_extension_headers():
    l4 = tcp("2001:db8::1", "2001:db8::2", 1234, 443, 1, 0, TCP_SYN)
    dest_opts = bytes([6, 0]) + b"\x01\x04\x00\x00\x00\x00"  # next=TCP, 8 bytes, PadN
    hop = bytes([60, 0]) + b"\x01\x04\x00\x00\x00\x00"  # next=dest opts
    d = decode_packet(ethernet(M2, M1, 0x86DD, ipv6("2001:db8::1", "2001:db8::2", 0, hop + dest_opts + l4)))
    assert d.ip_version == 6 and d.src == "2001:db8::1"
    assert d.l4 == "TCP" and d.dport == 443 and d.flags == "S"


def test_ipv6_fragment_header():
    frag_first = bytes([17, 0]) + struct.pack("!HI", 0x0001, 7)  # offset 0, M=1
    d = decode_packet(ethernet(M2, M1, 0x86DD, ipv6("2001:db8::1", "2001:db8::2", 44, frag_first + udp("2001:db8::1", "2001:db8::2", 9, 53, b""))))
    assert d.fragment and d.sport == 9
    frag_later = bytes([17, 0]) + struct.pack("!HI", 0x0010, 7)
    d2 = decode_packet(ethernet(M2, M1, 0x86DD, ipv6("2001:db8::1", "2001:db8::2", 44, frag_later + b"zz")))
    assert d2.fragment and d2.sport is None


def test_ipv6_truncated_ext():
    d = decode_packet(ethernet(M2, M1, 0x86DD, ipv6("2001:db8::1", "2001:db8::2", 0, b"\x06")))
    assert "ipv6-ext-truncated" in d.issues


def test_tcp_flags_and_options():
    opts = tcp_options(mss=1400, wscale=8, sack_perm=True, ts=(111, 222))
    d = decode_packet(eth4(tcp(A, B, 40000, 443, 5, 0, TCP_SYN, options=opts), 6))
    assert d.flags == "S"
    assert d.tcp_options == {"mss": 1400, "wscale": 8, "sack_permitted": True, "ts_val": 111, "ts_ecr": 222}
    assert d.tcp_seq == 5


def test_tcp_flag_string():
    assert tcp_flag_str(TCP_SYN | TCP_ACK) == "SA"
    assert tcp_flag_str(TCP_FIN | TCP_PSH | TCP_ACK) == "AFP"
    assert tcp_flag_str(TCP_RST) == "R"
    assert tcp_flag_str(0) == "."


def test_tcp_options_malformed():
    issues = []
    assert parse_tcp_options(b"\x02\x09\x05", issues) == {}
    assert issues == ["tcp-bad-option"]
    assert parse_tcp_options(b"\x01\x01\x00\x02\x04\x05\xb4") == {}


def test_tcp_bad_offset_and_truncated():
    seg = bytearray(tcp(A, B, 1, 2, 0, 0, TCP_ACK))
    seg[12] = 0xF0
    assert "tcp-bad-data-offset" in decode_packet(eth4(bytes(seg), 6)).issues
    assert "tcp-truncated" in decode_packet(eth4(b"\x00" * 10, 6)).issues


def test_tcp_payload():
    d = decode_packet(eth4(tcp(A, B, 1, 21, 0, 0, TCP_ACK | TCP_PSH, b"USER x\r\n"), 6))
    assert d.payload == b"USER x\r\n" and d.flags == "AP"


def test_udp_and_truncation():
    d = decode_packet(eth4(udp(A, B, 5353, 9999, b"payload"), 17))
    assert (d.sport, d.dport, d.payload) == (5353, 9999, b"payload")
    assert "udp-truncated" in decode_packet(eth4(b"\x00\x01", 17)).issues


def test_icmp_and_icmpv6():
    d = decode_packet(eth4(icmp_echo(1, 2), 1))
    assert d.l4 == "ICMP" and d.icmp_type == 8 and d.icmp_code == 0
    d6 = decode_packet(ethernet(M2, M1, 0x86DD, ipv6("2001:db8::1", "2001:db8::2", 58, icmp_echo(1, 2, v6=True))))
    assert d6.l4 == "ICMPv6" and d6.icmp_type == 128


def test_raw_ip_linktype():
    d = decode_packet(ipv4(A, B, 17, udp(A, B, 1, 2, b"")), LINKTYPE_RAW)
    assert d.src == A and d.l4 == "UDP"


def test_unsupported_linktype_and_non_ip():
    assert decode_packet(b"\x00" * 30, 147).issues == ["unsupported-linktype-147"]
    d = decode_packet(ethernet(M2, M1, 0x88CC, b"lldp"))
    assert d.src is None and "non-IP" in d.summary()


def test_short_frames():
    assert decode_packet(b"").issues == ["eth-truncated"]
    assert "ipv4-truncated" in decode_packet(ethernet(M2, M1, 0x0800, b"\x45\x00")).issues
    assert "ipv6-truncated" in decode_packet(ethernet(M2, M1, 0x86DD, b"\x60")).issues
