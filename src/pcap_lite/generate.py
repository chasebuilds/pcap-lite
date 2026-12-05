"""Byte-by-byte builders for synthetic packets and capture files.

Everything here uses documentation address ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), locally administered MAC
addresses, and names under .example, .test or .invalid. Nothing is captured.
"""

from __future__ import annotations

import hashlib
import ipaddress
import random
import struct
from dataclasses import dataclass

from .decode import (
    ETH_ARP,
    ETH_IPV4,
    ETH_IPV6,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    inet_checksum,
)

DNS_QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}


def local_mac(seed: str) -> bytes:
    """Deterministic locally administered unicast MAC (first octet 0x02 bit set, 0x01 clear)."""
    h = hashlib.sha256(seed.encode()).digest()
    return bytes([(h[0] & 0xFC) | 0x02]) + h[1:6]


def _ip(addr: str) -> bytes:
    return ipaddress.ip_address(addr).packed


def ethernet(dst: bytes, src: bytes, ethertype: int, payload: bytes, vlans: tuple[int, ...] = ()) -> bytes:
    tags = b"".join(struct.pack("!HH", 0x8100, v & 0x0FFF) for v in vlans)
    return dst + src + tags + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64, ident: int = 0, flags_frag: int = 0x4000,
         options: bytes = b"", bad_checksum: bool = False) -> bytes:
    ihl = 5 + len(options) // 4
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, ihl * 4 + len(payload), ident, flags_frag, ttl, proto, 0, _ip(src), _ip(dst)) + options
    csum = inet_checksum(hdr)
    if bad_checksum:
        csum ^= 0x5A5A
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:] + payload


def ipv6(src: str, dst: str, next_header: int, payload: bytes, hop: int = 64) -> bytes:
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), next_header, hop, _ip(src), _ip(dst)) + payload


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    if ":" in src:
        return _ip(src) + _ip(dst) + struct.pack("!IxxxB", length, proto)
    return _ip(src) + _ip(dst) + struct.pack("!xBH", proto, length)


def tcp_options(mss: int | None = 1460, wscale: int | None = 7, sack_perm: bool = True, ts: tuple[int, int] | None = None) -> bytes:
    out = b""
    if mss is not None:
        out += struct.pack("!BBH", 2, 4, mss)
    if sack_perm:
        out += b"\x04\x02"
    if ts is not None:
        out += struct.pack("!BBII", 8, 10, *ts)
    if wscale is not None:
        out += b"\x01" + struct.pack("!BBB", 3, 3, wscale)
    while len(out) % 4:
        out += b"\x01"
    return out


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"",
        options: bytes = b"", window: int = 64240) -> bytes:
    doff = (20 + len(options)) // 4
    hdr = struct.pack("!HHIIHHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (doff << 12) | flags, window, 0, 0) + options
    seg = hdr + payload
    csum = inet_checksum(_pseudo(src, dst, PROTO_TCP, len(seg)) + seg)
    return seg[:16] + struct.pack("!H", csum) + seg[18:]


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    csum = inet_checksum(_pseudo(src, dst, PROTO_UDP, len(seg)) + seg) or 0xFFFF
    return seg[:6] + struct.pack("!H", csum) + seg[8:]


def icmp_echo(ident: int, seq: int, v6: bool = False, payload: bytes = b"pcap-lite-ping") -> bytes:
    typ = 128 if v6 else 8
    msg = struct.pack("!BBHHH", typ, 0, 0, ident, seq) + payload
    return msg[:2] + struct.pack("!H", inet_checksum(msg)) + msg[4:]


def arp_request(sha: bytes, spa: str, tpa: str) -> bytes:
    return struct.pack("!HHBBH6s4s6s4s", 1, ETH_IPV4, 6, 4, 1, sha, _ip(spa), b"\x00" * 6, _ip(tpa))


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise ValueError(f"bad label length {len(raw)}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def dns_message(ident: int, qname: str, qtype: int = 1, response: bool = False, rcode: int = 0,
                answers: list[tuple[int, object]] | None = None, ttl: int = 300) -> bytes:
    """Build a DNS message. Answer owner names point back to the question (offset 12)."""
    flags = 0x0100 | (0x8180 if response else 0) | (rcode & 0xF)
    answers = answers or []
    msg = struct.pack("!HHHHHH", ident, flags, 1, len(answers), 0, 0) + encode_name(qname) + struct.pack("!HH", qtype, 1)
    for rtype, value in answers:
        if rtype == 1:
            rdata = _ip(str(value))
        elif rtype == 28:
            rdata = _ip(str(value))
        elif rtype == 16:
            text = str(value).encode()
            rdata = b"".join(bytes([len(text[i : i + 255])]) + text[i : i + 255] for i in range(0, max(len(text), 1), 255))
        elif rtype in (2, 5, 12):
            rdata = encode_name(str(value))
        else:
            rdata = bytes(value)  # type: ignore[arg-type]
        msg += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
    return msg


def client_hello(sni: str | None, alpn: list[str] | None = None, rng: random.Random | None = None) -> bytes:
    rng = rng or random.Random(0)
    exts = b""
    if sni is not None:
        host = sni.encode("ascii")
        entry = b"\x00" + struct.pack("!H", len(host)) + host
        exts += struct.pack("!HH", 0, len(entry) + 2) + struct.pack("!H", len(entry)) + entry
    if alpn:
        lst = b"".join(bytes([len(p)]) + p.encode() for p in alpn)
        exts += struct.pack("!HH", 16, len(lst) + 2) + struct.pack("!H", len(lst)) + lst
    exts += struct.pack("!HH", 43, 3) + b"\x02\x03\x04"  # supported_versions: TLS 1.3
    suites = struct.pack("!HHH", 0x1301, 0x1302, 0x1303)
    body = (
        struct.pack("!H", 0x0303) + bytes(rng.getrandbits(8) for _ in range(32)) + b"\x20" + bytes(rng.getrandbits(8) for _ in range(32))
        + struct.pack("!H", len(suites)) + suites + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


# --- File writers ---------------------------------------------------------


@dataclass
class Record:
    ts_ns: int
    data: bytes
    origlen: int | None = None


def write_pcap(records: list[Record], byte_order: str = "<", nanosecond: bool = False, snaplen: int = 65535, linktype: int = 1) -> bytes:
    e = byte_order
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    out = [struct.pack(e + "IHHIIII", magic, 2, 4, 0, 0, snaplen, linktype)]
    for r in records:
        data = r.data[:snaplen] if snaplen else r.data
        orig = r.origlen if r.origlen is not None else len(r.data)
        sec, rem = divmod(r.ts_ns, 1_000_000_000)
        frac = rem if nanosecond else rem // 1000
        out.append(struct.pack(e + "IIII", sec, frac, len(data), orig) + data)
    return b"".join(out)


def _block(e: str, btype: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    total = 12 + len(body)
    return struct.pack(e + "II", btype, total) + body + struct.pack(e + "I", total)


def _opt(e: str, code: int, value: bytes) -> bytes:
    return struct.pack(e + "HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def ns_to_ticks(ts_ns: int, tsresol: int) -> int:
    exp = tsresol & 0x7F
    if tsresol & 0x80:
        return (ts_ns << exp) // 1_000_000_000
    return ts_ns * 10**exp // 1_000_000_000


def pcapng_section(records: list[Record], byte_order: str = "<", tsresol: int = 6, snaplen: int = 0, linktype: int = 1,
                   use_spb: bool = False, unknown_block: bool = False, if_name: str = "eth0") -> bytes:
    e = byte_order
    shb = _block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1) + _opt(e, 4, b"pcap-lite generator") + _opt(e, 0, b""))
    idb_opts = _opt(e, 2, if_name.encode()) + _opt(e, 9, bytes([tsresol])) + _opt(e, 0, b"")
    idb = _block(e, 1, struct.pack(e + "HHI", linktype, 0, snaplen) + idb_opts)
    out = [shb, idb]
    if unknown_block:
        out.append(_block(e, 0x0BAD0001, b"vendor-specific-data"))
    for r in records:
        data = r.data[:snaplen] if snaplen else r.data
        orig = r.origlen if r.origlen is not None else len(r.data)
        if use_spb:
            out.append(_block(e, 3, struct.pack(e + "I", orig) + data))
        else:
            ticks = ns_to_ticks(r.ts_ns, tsresol)
            out.append(_block(e, 6, struct.pack(e + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), orig) + data))
    return b"".join(out)


def write_pcapng(records: list[Record], byte_order: str = "<", tsresol: int = 6, snaplen: int = 0, linktype: int = 1,
                 use_spb: bool = False, unknown_block: bool = False) -> bytes:
    return pcapng_section(records, byte_order, tsresol, snaplen, linktype, use_spb, unknown_block)


# --- Traffic builder -------------------------------------------------------


class Traffic:
    """Accumulates timestamped Ethernet frames for synthetic scenarios."""

    def __init__(self, seed: int = 0, start: float = 1_767_225_600.0):
        self.rng = random.Random(seed)
        self.start = start
        self.records: list[Record] = []
        self._ident = 0

    def _id(self) -> int:
        self._ident = (self._ident + 1) & 0xFFFF
        return self._ident

    def frame(self, t: float, src: str, dst: str, proto: int, l4: bytes, vlans: tuple[int, ...] = ()) -> None:
        if ":" in src:
            l3, et = ipv6(src, dst, proto, l4), ETH_IPV6
        else:
            l3, et = ipv4(src, dst, proto, l4, ident=self._id()), ETH_IPV4
        frame = ethernet(local_mac(dst), local_mac(src), et, l3, vlans)
        self.records.append(Record(int(round((self.start + t) * 1e9)), frame))

    def raw(self, t: float, frame: bytes) -> None:
        self.records.append(Record(int(round((self.start + t) * 1e9)), frame))

    def udp(self, t: float, src: str, dst: str, sport: int, dport: int, payload: bytes) -> None:
        self.frame(t, src, dst, PROTO_UDP, udp(src, dst, sport, dport, payload))

    def dns(self, t: float, client: str, resolver: str, name: str, qtype: str = "A", rcode: int = 0,
            answers: list[tuple[int, object]] | None = None, sport: int | None = None, rtt: float = 0.012) -> None:
        sport = sport or self.rng.randint(20000, 60999)
        ident = self.rng.randint(0, 0xFFFF)
        qt = DNS_QTYPES[qtype]
        self.udp(t, client, resolver, sport, 53, dns_message(ident, name, qt))
        self.udp(t + rtt, resolver, client, 53, sport, dns_message(ident, name, qt, True, rcode, answers if rcode == 0 else []))

    def tcp_session(self, t: float, client: str, server: str, dport: int, exchange: list[tuple[str, bytes]] = (),
                    sport: int | None = None, rtt: float = 0.02, close: str = "fin", vlans: tuple[int, ...] = ()) -> float:
        sport = sport or self.rng.randint(32768, 60999)
        cs, ss = self.rng.getrandbits(32), self.rng.getrandbits(32)
        opts = tcp_options(ts=(self.rng.getrandbits(32), 0))
        self.frame(t, client, server, PROTO_TCP, tcp(client, server, sport, dport, cs, 0, TCP_SYN, options=opts), vlans)
        self.frame(t + rtt / 2, server, client, PROTO_TCP, tcp(server, client, dport, sport, ss, cs + 1, TCP_SYN | TCP_ACK, options=tcp_options()), vlans)
        t += rtt
        cs += 1
        ss += 1
        self.frame(t, client, server, PROTO_TCP, tcp(client, server, sport, dport, cs, ss, TCP_ACK), vlans)
        for who, data in exchange:
            t += rtt / 2
            if who == "c":
                self.frame(t, client, server, PROTO_TCP, tcp(client, server, sport, dport, cs, ss, TCP_ACK | TCP_PSH, data), vlans)
                cs += len(data)
            else:
                self.frame(t, server, client, PROTO_TCP, tcp(server, client, dport, sport, ss, cs, TCP_ACK | TCP_PSH, data), vlans)
                ss += len(data)
        t += rtt / 2
        if close == "fin":
            self.frame(t, client, server, PROTO_TCP, tcp(client, server, sport, dport, cs, ss, TCP_FIN | TCP_ACK), vlans)
            self.frame(t + rtt / 2, server, client, PROTO_TCP, tcp(server, client, dport, sport, ss, cs + 1, TCP_FIN | TCP_ACK), vlans)
            self.frame(t + rtt, client, server, PROTO_TCP, tcp(client, server, sport, dport, cs + 1, ss + 1, TCP_ACK), vlans)
            t += rtt
        elif close == "rst":
            self.frame(t, client, server, PROTO_TCP, tcp(client, server, sport, dport, cs, ss, TCP_RST | TCP_ACK), vlans)
        return t

    def syn_probe(self, t: float, client: str, server: str, dport: int, open_port: bool, sport: int | None = None) -> None:
        sport = sport or self.rng.randint(32768, 60999)
        seq = self.rng.getrandbits(32)
        self.frame(t, client, server, PROTO_TCP, tcp(client, server, sport, dport, seq, 0, TCP_SYN, options=tcp_options(wscale=None, sack_perm=False)))
        if open_port:
            ss = self.rng.getrandbits(32)
            self.frame(t + 0.001, server, client, PROTO_TCP, tcp(server, client, dport, sport, ss, seq + 1, TCP_SYN | TCP_ACK, options=tcp_options()))
            self.frame(t + 0.002, client, server, PROTO_TCP, tcp(client, server, sport, dport, seq + 1, 0, TCP_RST))
        else:
            self.frame(t + 0.001, server, client, PROTO_TCP, tcp(server, client, dport, sport, 0, seq + 1, TCP_RST | TCP_ACK))

    def ping(self, t: float, src: str, dst: str, seq: int = 1) -> None:
        v6 = ":" in src
        proto = PROTO_ICMPV6 if v6 else PROTO_ICMP
        msg = icmp_echo(0x1234, seq, v6)
        if v6:
            # ICMPv6 checksum covers a pseudo-header
            msg = msg[:2] + b"\x00\x00" + msg[4:]
            msg = msg[:2] + struct.pack("!H", inet_checksum(_pseudo(src, dst, PROTO_ICMPV6, len(msg)) + msg)) + msg[4:]
        self.frame(t, src, dst, proto, msg)
        reply = bytearray(msg)
        reply[0] = 129 if v6 else 0
        reply[2:4] = b"\x00\x00"
        if v6:
            reply[2:4] = struct.pack("!H", inet_checksum(_pseudo(dst, src, PROTO_ICMPV6, len(reply)) + bytes(reply)))
        else:
            reply[2:4] = struct.pack("!H", inet_checksum(bytes(reply)))
        self.frame(t + 0.003, dst, src, proto, bytes(reply))

    def arp(self, t: float, src: str, target: str) -> None:
        sha = local_mac(src)
        self.raw(t, ethernet(b"\xff" * 6, sha, ETH_ARP, arp_request(sha, src, target)))

    def sorted_records(self) -> list[Record]:
        return sorted(self.records, key=lambda r: r.ts_ns)
