"""Bidirectional 5-tuple flow table."""

from __future__ import annotations

from dataclasses import dataclass, field

from .decode import PROTO_TCP, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, Decoded
from .reader import Packet

MAX_SAMPLES = 3
SAMPLE_BYTES = 512


def hostport(ip: str, port: int | None) -> str:
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


@dataclass
class Flow:
    proto: str
    client: str
    cport: int
    server: str
    sport: int
    first_ts: float = 0.0
    last_ts: float = 0.0
    packets: int = 0
    bytes: int = 0
    packets_c2s: int = 0
    packets_s2c: int = 0
    bytes_c2s: int = 0
    bytes_s2c: int = 0
    syn: bool = False
    synack: bool = False
    handshake: bool = False
    fin: bool = False
    rst: bool = False
    sni: str | None = None
    alpn: list[str] = field(default_factory=list)
    c2s_samples: list[bytes] = field(default_factory=list)
    s2c_samples: list[bytes] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return max(0.0, self.last_ts - self.first_ts)

    @property
    def key(self) -> str:
        return f"{self.proto} {hostport(self.client, self.cport)} -> {hostport(self.server, self.sport)}"

    @property
    def state(self) -> str:
        if self.proto != "TCP":
            return "-"
        if self.rst:
            return "reset"
        if self.handshake and self.fin:
            return "closed"
        if self.handshake:
            return "established"
        if self.syn and not self.synack:
            return "syn-only"
        if self.syn:
            return "half-open"
        return "midstream"

    def to_dict(self) -> dict:
        return {
            "proto": self.proto, "client": self.client, "client_port": self.cport, "server": self.server, "server_port": self.sport,
            "first_ts": round(self.first_ts, 6), "last_ts": round(self.last_ts, 6), "duration": round(self.duration, 6),
            "packets": self.packets, "bytes": self.bytes, "packets_c2s": self.packets_c2s, "packets_s2c": self.packets_s2c,
            "bytes_c2s": self.bytes_c2s, "bytes_s2c": self.bytes_s2c, "state": self.state, "handshake": self.handshake,
            "syn": self.syn, "fin": self.fin, "rst": self.rst, "sni": self.sni, "alpn": ",".join(self.alpn),
        }


CSV_FIELDS = list(Flow("TCP", "", 0, "", 0).to_dict().keys())


class FlowTable:
    def __init__(self) -> None:
        self._flows: dict[tuple, Flow] = {}
        self.order: list[Flow] = []
        self.non_ip = 0

    @property
    def flows(self) -> list[Flow]:
        return self.order

    def add(self, pkt: Packet, d: Decoded) -> Flow | None:
        if d.src is None or d.dst is None or d.proto is None:
            self.non_ip += 1
            return None
        proto = d.l4 or "IP"
        sp, dp = d.sport or 0, d.dport or 0
        a, b = (d.src, sp), (d.dst, dp)
        key = (proto, *sorted([a, b]))
        flow = self._flows.get(key)
        if flow is None:
            # A SYN-ACK first means the capture started mid-handshake: the sender is the server.
            if d.tcp_flags is not None and d.tcp_flags & TCP_SYN and d.tcp_flags & TCP_ACK:
                a, b = b, a
            flow = Flow(proto, a[0], a[1], b[0], b[1], pkt.ts, pkt.ts)
            self._flows[key] = flow
            self.order.append(flow)
        c2s = (d.src, sp) == (flow.client, flow.cport)
        flow.packets += 1
        flow.bytes += pkt.origlen
        flow.first_ts = min(flow.first_ts, pkt.ts)
        flow.last_ts = max(flow.last_ts, pkt.ts)
        if c2s:
            flow.packets_c2s += 1
            flow.bytes_c2s += pkt.origlen
        else:
            flow.packets_s2c += 1
            flow.bytes_s2c += pkt.origlen
        if d.payload and not d.fragment:
            samples = flow.c2s_samples if c2s else flow.s2c_samples
            if len(samples) < MAX_SAMPLES:
                samples.append(d.payload[:SAMPLE_BYTES])
        if d.proto == PROTO_TCP and d.tcp_flags is not None:
            f = d.tcp_flags
            if f & TCP_SYN and not f & TCP_ACK and c2s:
                flow.syn = True
            elif f & TCP_SYN and f & TCP_ACK and not c2s:
                flow.synack = True
            elif c2s and f & TCP_ACK and flow.syn and flow.synack and not f & TCP_RST:
                flow.handshake = True
            if f & TCP_FIN:
                flow.fin = True
            if f & TCP_RST:
                flow.rst = True
        if d.tls is not None and d.tls.sni and flow.sni is None:
            flow.sni = d.tls.sni
            flow.alpn = list(d.tls.alpn)
        return flow


def top_talkers(flows: list[Flow], n: int = 10) -> list[dict]:
    sent: dict[str, list[int]] = {}
    for f in flows:
        for ip, b, p in ((f.client, f.bytes_c2s, f.packets_c2s), (f.server, f.bytes_s2c, f.packets_s2c)):
            row = sent.setdefault(ip, [0, 0, 0])
            row[0] += b
            row[1] += p
            row[2] += 1
    ranked = sorted(sent.items(), key=lambda kv: (-kv[1][0], kv[0]))[:n]
    return [{"ip": ip, "bytes_sent": v[0], "packets_sent": v[1], "flows": v[2]} for ip, v in ranked]
