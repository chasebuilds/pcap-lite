"""Tie the reader, decoders, flow table and detections together."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .decode import DNS_TYPES, Decoded, decode_packet
from .detect import Config, Finding, run_detections
from .flows import Flow, FlowTable, top_talkers
from .reader import Capture, read_capture


@dataclass
class DnsEvent:
    ts: float
    client: str
    server: str
    id: int
    response: bool
    name: str
    qtype: int
    rcode: int | None
    answers: list[str] = field(default_factory=list)

    @property
    def type_name(self) -> str:
        return DNS_TYPES.get(self.qtype, str(self.qtype))

    def to_dict(self) -> dict:
        return {
            "ts": round(self.ts, 6), "client": self.client, "server": self.server, "id": self.id,
            "kind": "response" if self.response else "query", "name": self.name, "type": self.type_name,
            "rcode": None if self.rcode is None else {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(self.rcode, str(self.rcode)),
            "answers": self.answers,
        }


@dataclass
class Analysis:
    source: str
    capture: Capture
    decoded: list[Decoded]
    flows: list[Flow]
    dns: list[DnsEvent]
    findings: list[Finding]
    suppressed: list[Finding]
    config: Config
    stats: dict

    def talkers(self, n: int = 10) -> list[dict]:
        return top_talkers(self.flows, n)


def dns_events(capture: Capture, decoded: list[Decoded]) -> list[DnsEvent]:
    out = []
    for pkt, d in zip(capture.packets, decoded, strict=True):
        m = d.dns
        if m is None or not m.questions or d.src is None or d.dst is None:
            continue
        q = m.questions[0]
        client, server = (d.dst, d.src) if m.qr else (d.src, d.dst)
        answers = [r.data for r in m.answers if r.rtype in (1, 28, 5, 16)]
        out.append(DnsEvent(pkt.ts, client, server, m.id, m.qr, q.name, q.qtype, m.rcode if m.qr else None, answers))
    return out


def analyze(capture: Capture, config: Config | None = None, source: str = "") -> Analysis:
    cfg = config or Config()
    decoded = [decode_packet(p.data, p.linktype) for p in capture.packets]
    table = FlowTable()
    for p, d in zip(capture.packets, decoded, strict=True):
        table.add(p, d)
    events = dns_events(capture, decoded)
    findings, suppressed = run_detections(table.flows, events, cfg)
    protos = Counter(d.l4 or "other" for d in decoded)
    issues = Counter(i.split(":")[0] for d in decoded for i in d.issues)
    stats = {
        "protocols": dict(protos.most_common()),
        "ip_checksum_errors": sum(1 for d in decoded if d.ip_checksum_ok is False),
        "fragments": sum(1 for d in decoded if d.fragment),
        "vlan_tagged": sum(1 for d in decoded if d.vlans),
        "tls_client_hellos": sum(1 for d in decoded if d.tls is not None),
        "dns_messages": len(events),
        "non_ip_packets": table.non_ip,
        "decode_issues": dict(issues.most_common()),
    }
    return Analysis(source, capture, decoded, table.flows, events, findings, suppressed, cfg, stats)


def analyze_bytes(data: bytes, config: Config | None = None, source: str = "") -> Analysis:
    return analyze(read_capture(data), config, source)


def analyze_file(path: str | Path, config: Config | None = None) -> Analysis:
    p = Path(path)
    return analyze(read_capture(p.read_bytes()), config, p.name)
