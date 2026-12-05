"""Protocol decoders: Ethernet II, 802.1Q, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, TLS ClientHello.

Every decoder bounds-checks before reading and records problems in
``Decoded.issues`` instead of raising.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_IPV6 = 0x86DD
ETH_VLAN = (0x8100, 0x88A8)

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK, TCP_URG, TCP_ECE, TCP_CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80
_FLAG_LETTERS = [(TCP_SYN, "S"), (TCP_ACK, "A"), (TCP_FIN, "F"), (TCP_RST, "R"), (TCP_PSH, "P"), (TCP_URG, "U"), (TCP_ECE, "E"), (TCP_CWR, "C")]

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
MAX_DNS_RECORDS = 64


class _Short(Exception):
    pass


class DnsError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def inet_checksum(data: bytes) -> int:
    """RFC 1071 ones-complement checksum. A header with a valid checksum sums to 0."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def fmt_mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def fmt_ip(b: bytes) -> str:
    return str(ipaddress.ip_address(b))


def tcp_flag_str(flags: int | None) -> str:
    if flags is None:
        return ""
    return "".join(ch for bit, ch in _FLAG_LETTERS if flags & bit) or "."


@dataclass
class DnsQuestion:
    name: str
    qtype: int
    qclass: int

    @property
    def type_name(self) -> str:
        return DNS_TYPES.get(self.qtype, str(self.qtype))


@dataclass
class DnsRecord:
    name: str
    rtype: int
    rclass: int
    ttl: int
    data: str

    @property
    def type_name(self) -> str:
        return DNS_TYPES.get(self.rtype, str(self.rtype))


@dataclass
class DnsMessage:
    id: int
    qr: bool
    opcode: int
    aa: bool
    tc: bool
    rd: bool
    ra: bool
    rcode: int
    counts: tuple[int, int, int, int]
    questions: list[DnsQuestion] = field(default_factory=list)
    answers: list[DnsRecord] = field(default_factory=list)
    authority: list[DnsRecord] = field(default_factory=list)
    additional: list[DnsRecord] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)

    @property
    def rcode_name(self) -> str:
        return DNS_RCODES.get(self.rcode, str(self.rcode))


@dataclass
class ClientHello:
    version: int
    sni: str | None = None
    alpn: list[str] = field(default_factory=list)
    cipher_suites: int = 0
    extensions: list[int] = field(default_factory=list)
    truncated: bool = False


@dataclass
class Decoded:
    linktype: int = LINKTYPE_ETHERNET
    eth_src: str | None = None
    eth_dst: str | None = None
    vlans: list[int] = field(default_factory=list)
    ethertype: int | None = None
    arp: dict | None = None
    ip_version: int | None = None
    src: str | None = None
    dst: str | None = None
    proto: int | None = None
    ttl: int | None = None
    ip_checksum_ok: bool | None = None
    fragment: bool = False
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int | None = None
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    tcp_window: int | None = None
    tcp_options: dict = field(default_factory=dict)
    icmp_type: int | None = None
    icmp_code: int | None = None
    payload: bytes = b""
    dns: DnsMessage | None = None
    tls: ClientHello | None = None
    issues: list[str] = field(default_factory=list)

    @property
    def l4(self) -> str | None:
        if self.arp is not None:
            return "ARP"
        return {PROTO_TCP: "TCP", PROTO_UDP: "UDP", PROTO_ICMP: "ICMP", PROTO_ICMPV6: "ICMPv6"}.get(self.proto, None if self.proto is None else f"IP-{self.proto}")

    @property
    def flags(self) -> str:
        return tcp_flag_str(self.tcp_flags)

    def summary(self) -> str:
        if self.arp is not None:
            a = self.arp
            op = {1: "who-has", 2: "is-at"}.get(a.get("op"), f"op{a.get('op')}")
            return f"ARP {op} {a.get('tpa')} tell {a.get('spa')}"
        if self.src is None:
            et = f"0x{self.ethertype:04x}" if self.ethertype is not None else "?"
            return f"non-IP ethertype {et}"
        name = self.l4 or "?"
        ends = f"{_hp(self.src, self.sport)} > {_hp(self.dst, self.dport)}"
        extra = ""
        if self.proto == PROTO_TCP:
            extra = f" [{self.flags}] len={len(self.payload)}"
        elif self.icmp_type is not None:
            extra = f" type={self.icmp_type} code={self.icmp_code}"
        elif self.proto == PROTO_UDP:
            extra = f" len={len(self.payload)}"
        if self.dns is not None and self.dns.questions:
            q = self.dns.questions[0]
            kind = "response" if self.dns.qr else "query"
            extra += f" DNS {kind} {q.type_name} {q.name}"
            if self.dns.qr:
                extra += f" {self.dns.rcode_name}"
        if self.tls is not None:
            extra += f" TLS ClientHello sni={self.tls.sni or '-'}"
        if self.fragment:
            extra += " (fragment)"
        if self.ip_checksum_ok is False:
            extra += " (bad IP checksum)"
        if self.vlans:
            extra += f" vlan={','.join(map(str, self.vlans))}"
        return f"{name} {ends}{extra}"


def _hp(ip: str | None, port: int | None) -> str:
    if port is None:
        return str(ip)
    return f"[{ip}]:{port}" if ip and ":" in ip else f"{ip}:{port}"


def decode_packet(data: bytes, linktype: int = LINKTYPE_ETHERNET) -> Decoded:
    d = Decoded(linktype=linktype)
    try:
        if linktype == LINKTYPE_ETHERNET:
            _ethernet(bytes(data), d)
        elif linktype == LINKTYPE_RAW:
            _raw_ip(bytes(data), d)
        else:
            d.issues.append(f"unsupported-linktype-{linktype}")
    except (struct.error, IndexError, ValueError) as exc:  # defensive backstop
        d.issues.append(f"decode-error:{type(exc).__name__}")
    return d


def _raw_ip(data: bytes, d: Decoded) -> None:
    if not data:
        d.issues.append("empty")
        return
    v = data[0] >> 4
    if v == 4:
        _ipv4(data, d)
    elif v == 6:
        _ipv6(data, d)
    else:
        d.issues.append("raw-not-ip")


def _ethernet(data: bytes, d: Decoded) -> None:
    if len(data) < 14:
        d.issues.append("eth-truncated")
        return
    d.eth_dst, d.eth_src = fmt_mac(data[0:6]), fmt_mac(data[6:12])
    etype = struct.unpack_from("!H", data, 12)[0]
    off = 14
    while etype in ETH_VLAN and len(d.vlans) < 4:
        if len(data) < off + 4:
            d.issues.append("vlan-truncated")
            return
        tci, etype = struct.unpack_from("!HH", data, off)
        d.vlans.append(tci & 0x0FFF)
        off += 4
    d.ethertype = etype
    body = data[off:]
    if etype == ETH_IPV4:
        _ipv4(body, d)
    elif etype == ETH_IPV6:
        _ipv6(body, d)
    elif etype == ETH_ARP:
        _arp(body, d)


def _arp(b: bytes, d: Decoded) -> None:
    if len(b) < 8:
        d.issues.append("arp-truncated")
        return
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", b, 0)
    arp = {"htype": htype, "ptype": ptype, "op": op}
    if htype == 1 and ptype == ETH_IPV4 and hlen == 6 and plen == 4:
        if len(b) < 28:
            d.issues.append("arp-truncated")
        else:
            arp.update(sha=fmt_mac(b[8:14]), spa=fmt_ip(b[14:18]), tha=fmt_mac(b[18:24]), tpa=fmt_ip(b[24:28]))
    d.arp = arp


def _ipv4(b: bytes, d: Decoded) -> None:
    if len(b) < 20:
        d.issues.append("ipv4-truncated")
        return
    vihl = b[0]
    if vihl >> 4 != 4:
        d.issues.append("ipv4-bad-version")
        return
    ihl = (vihl & 0x0F) * 4
    if ihl < 20 or ihl > len(b):
        d.issues.append("ipv4-bad-ihl")
        return
    total, _ident, ff, ttl, proto = struct.unpack_from("!HHHBB", b, 2)
    d.ip_version, d.ttl, d.proto = 4, ttl, proto
    d.src, d.dst = fmt_ip(b[12:16]), fmt_ip(b[16:20])
    d.ip_checksum_ok = inet_checksum(b[:ihl]) == 0
    mf, frag_off = bool(ff & 0x2000), ff & 0x1FFF
    d.fragment = mf or frag_off > 0
    if total < ihl:
        d.issues.append("ipv4-bad-total-length")
        total = len(b)
    if total > len(b):
        d.issues.append("ipv4-truncated-payload")
    payload = b[ihl:total]
    if frag_off:
        d.payload = payload
        return
    _l4(proto, payload, d)


_V6_EXT_GENERIC = (0, 43, 60)


def _ipv6(b: bytes, d: Decoded) -> None:
    if len(b) < 40:
        d.issues.append("ipv6-truncated")
        return
    if b[0] >> 4 != 6:
        d.issues.append("ipv6-bad-version")
        return
    plen, nh, hop = struct.unpack_from("!HBB", b, 4)
    d.ip_version, d.ttl = 6, hop
    d.src, d.dst = fmt_ip(b[8:24]), fmt_ip(b[24:40])
    if 40 + plen > len(b):
        d.issues.append("ipv6-truncated-payload")
    rest = b[40 : 40 + plen]
    for _ in range(8):
        if nh in _V6_EXT_GENERIC or nh == 51:
            if len(rest) < 2:
                d.issues.append("ipv6-ext-truncated")
                d.proto = nh
                return
            size = (rest[1] + 2) * 4 if nh == 51 else (rest[1] + 1) * 8
            if size > len(rest):
                d.issues.append("ipv6-ext-truncated")
                d.proto = nh
                return
            nh, rest = rest[0], rest[size:]
        elif nh == 44:
            if len(rest) < 8:
                d.issues.append("ipv6-ext-truncated")
                d.proto = nh
                return
            fo = struct.unpack_from("!H", rest, 2)[0]
            d.fragment = True
            nh, rest = rest[0], rest[8:]
            if fo >> 3:
                d.proto = nh
                d.payload = rest
                return
        else:
            break
    d.proto = nh
    if nh == 59:
        return
    _l4(nh, rest, d)


def _l4(proto: int, b: bytes, d: Decoded) -> None:
    if proto == PROTO_TCP:
        _tcp(b, d)
    elif proto == PROTO_UDP:
        _udp(b, d)
    elif proto in (PROTO_ICMP, PROTO_ICMPV6):
        if len(b) < 4:
            d.issues.append("icmp-truncated")
            return
        d.icmp_type, d.icmp_code = b[0], b[1]
        d.payload = b[4:]
    else:
        d.payload = b


def _tcp(b: bytes, d: Decoded) -> None:
    if len(b) < 20:
        d.issues.append("tcp-truncated")
        return
    sport, dport, seq, ack, offflags, win = struct.unpack_from("!HHIIHH", b, 0)
    d.sport, d.dport, d.tcp_seq, d.tcp_ack, d.tcp_window = sport, dport, seq, ack, win
    d.tcp_flags = offflags & 0x01FF
    doff = (offflags >> 12) * 4
    if doff < 20 or doff > len(b):
        d.issues.append("tcp-bad-data-offset")
        return
    d.tcp_options = parse_tcp_options(b[20:doff], d.issues)
    d.payload = b[doff:]
    if d.payload[:1] == b"\x16":
        d.tls = parse_client_hello(d.payload)


def parse_tcp_options(opts: bytes, issues: list[str] | None = None) -> dict:
    out: dict = {}
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts) or opts[i + 1] < 2 or i + opts[i + 1] > len(opts):
            if issues is not None:
                issues.append("tcp-bad-option")
            break
        ln = opts[i + 1]
        val = opts[i + 2 : i + ln]
        if kind == 2 and ln == 4:
            out["mss"] = struct.unpack("!H", val)[0]
        elif kind == 3 and ln == 3:
            out["wscale"] = val[0]
        elif kind == 4 and ln == 2:
            out["sack_permitted"] = True
        elif kind == 5:
            out["sack_blocks"] = (ln - 2) // 8
        elif kind == 8 and ln == 10:
            out["ts_val"], out["ts_ecr"] = struct.unpack("!II", val)
        else:
            out.setdefault("other", []).append(kind)
        i += ln
    return out


def _udp(b: bytes, d: Decoded) -> None:
    if len(b) < 8:
        d.issues.append("udp-truncated")
        return
    sport, dport, length = struct.unpack_from("!HHH", b, 0)
    d.sport, d.dport = sport, dport
    if length < 8:
        d.issues.append("udp-bad-length")
        length = len(b)
    if length > len(b):
        d.issues.append("udp-truncated-payload")
    d.payload = b[8:length]
    if 53 in (sport, dport):
        if len(d.payload) < 12:
            d.issues.append("dns-truncated")
        else:
            d.dns = parse_dns(d.payload)


# --- DNS (RFC 1035) -------------------------------------------------------


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    """Read a possibly compressed name. Returns (name, offset after the name in place)."""
    labels: list[str] = []
    seen: set[int] = set()
    after: int | None = None
    total = 0
    while True:
        if off >= len(msg):
            raise DnsError("name-truncated")
        ln = msg[off]
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DnsError("pointer-truncated")
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if ptr in seen:
                raise DnsError("compression-loop")
            seen.add(ptr)
            if after is None:
                after = off + 2
            off = ptr
            continue
        if ln & 0xC0:
            raise DnsError("bad-label-type")
        if ln == 0:
            off += 1
            break
        if off + 1 + ln > len(msg):
            raise DnsError("label-truncated")
        total += ln + 1
        if total > 255:
            raise DnsError("name-too-long")
        labels.append(msg[off + 1 : off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return (".".join(labels) or "."), (after if after is not None else off)


def _rdata(msg: bytes, rtype: int, start: int, rdlen: int) -> str:
    rd = msg[start : start + rdlen]
    if rtype == 1 and rdlen == 4:
        return fmt_ip(rd)
    if rtype == 28 and rdlen == 16:
        return fmt_ip(rd)
    if rtype in (2, 5, 12):
        return read_name(msg, start)[0]
    if rtype == 15 and rdlen >= 3:
        return f"{struct.unpack_from('!H', rd)[0]} {read_name(msg, start + 2)[0]}"
    if rtype == 16:
        parts, i = [], 0
        while i < len(rd):
            n = rd[i]
            parts.append(rd[i + 1 : i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
        return " ".join(parts)
    if rtype == 6:
        return read_name(msg, start)[0]
    return f"<{rdlen} bytes>"


def parse_dns(msg: bytes) -> DnsMessage | None:
    if len(msg) < 12:
        return None
    ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", msg, 0)
    m = DnsMessage(
        id=ident, qr=bool(flags & 0x8000), opcode=(flags >> 11) & 0xF, aa=bool(flags & 0x0400), tc=bool(flags & 0x0200),
        rd=bool(flags & 0x0100), ra=bool(flags & 0x0080), rcode=flags & 0xF, counts=(qd, an, ns, ar),
    )
    off = 12
    try:
        for _ in range(min(qd, 32)):
            name, off = read_name(msg, off)
            if off + 4 > len(msg):
                raise DnsError("question-truncated")
            qtype, qclass = struct.unpack_from("!HH", msg, off)
            off += 4
            m.questions.append(DnsQuestion(name, qtype, qclass))
        budget = MAX_DNS_RECORDS
        for section, count in ((m.answers, an), (m.authority, ns), (m.additional, ar)):
            for _ in range(count):
                if budget == 0:
                    m.issues.append("record-cap")
                    return m
                budget -= 1
                name, off = read_name(msg, off)
                if off + 10 > len(msg):
                    raise DnsError("rr-truncated")
                rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", msg, off)
                off += 10
                if off + rdlen > len(msg):
                    raise DnsError("rdata-truncated")
                data = _rdata(msg, rtype, off, rdlen)
                off += rdlen
                section.append(DnsRecord(name, rtype, rclass, ttl, data))
    except DnsError as exc:
        m.issues.append(exc.code)
    return m


# --- TLS ClientHello (RFC 8446 4.1.2, SNI RFC 6066, ALPN RFC 7301) ---------


class _Cur:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise _Short
        out = self.b[self.i : self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())


def parse_client_hello(buf: bytes) -> ClientHello | None:
    """Parse the first TLS record if it carries a ClientHello. No reassembly."""
    if len(buf) < 9 or buf[0] != 22 or buf[1] != 3:
        return None
    rec_len = struct.unpack_from("!H", buf, 3)[0]
    frag = buf[5 : 5 + rec_len]
    if frag[0] != 1:
        return None
    hs_len = int.from_bytes(frag[1:4], "big")
    body = frag[4 : 4 + hs_len]
    ch = ClientHello(version=0, truncated=len(buf) - 5 < rec_len or len(frag) - 4 < hs_len)
    c = _Cur(body)
    try:
        ch.version = c.u16()
        c.take(32)
        c.vec8()
        ch.cipher_suites = len(c.vec16()) // 2
        c.vec8()
        if c.i == len(body):
            return ch
        ext = _Cur(c.vec16())
        while ext.i < len(ext.b):
            etype = ext.u16()
            edata = ext.vec16()
            ch.extensions.append(etype)
            if etype == 0:
                ch.sni = _sni(edata)
            elif etype == 16:
                ch.alpn = _alpn(edata)
    except _Short:
        ch.truncated = True
    return ch


def _sni(data: bytes) -> str | None:
    c = _Cur(data)
    lst = _Cur(c.vec16())
    while lst.i < len(lst.b):
        kind = lst.u8()
        name = lst.vec16()
        if kind == 0:
            return name.decode("ascii", "replace")
    return None


def _alpn(data: bytes) -> list[str]:
    c = _Cur(data)
    lst = _Cur(c.vec16())
    out = []
    while lst.i < len(lst.b):
        out.append(lst.vec8().decode("ascii", "replace"))
    return out
