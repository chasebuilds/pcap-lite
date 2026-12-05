"""Triage detections over decoded packets, DNS events and flows.

Each detection has an id, a severity, a plain explanation and notes on known
false positives. Thresholds live in :class:`Config` and can be overridden from
a JSON file.
"""

from __future__ import annotations

import json
import math
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import TYPE_CHECKING

from .flows import Flow, hostport

if TYPE_CHECKING:
    from .analysis import DnsEvent

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Config:
    long_label_min: int = 50
    entropy_min_names: int = 8
    entropy_min_sub_len: int = 16
    entropy_min_bits: float = 3.5
    entropy_min_norm: float = 0.95
    nxdomain_min_responses: int = 10
    nxdomain_rate: float = 0.5
    txt_burst_count: int = 10
    txt_burst_window: float = 60.0
    beacon_min_connections: int = 8
    beacon_max_cv: float = 0.15
    beacon_max_plain_cv: float = 0.5
    beacon_min_interval: float = 5.0
    scan_min_ports: int = 15
    scan_max_completion: float = 0.2
    suspicious_tlds: tuple[str, ...] = ("zip", "mov", "top", "xyz", "invalid")
    allow_domains: tuple[str, ...] = ()
    allow_ips: tuple[str, ...] = ()
    allow_ports: tuple[int, ...] = (53, 123)

    @classmethod
    def from_dict(cls, d: dict) -> Config:
        known = {f.name: f for f in fields(cls)}
        kw = {}
        for k, v in d.items():
            if k not in known:
                raise ValueError(f"unknown config key: {k}")
            kw[k] = tuple(v) if isinstance(v, list) else v
        return cls(**kw)

    @classmethod
    def from_file(cls, path: str | Path) -> Config:
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict:
        return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(self).items()}


@dataclass(frozen=True)
class DetectionInfo:
    id: str
    title: str
    severity: str
    what: str
    false_positives: str


DETECTIONS: dict[str, DetectionInfo] = {
    d.id: d
    for d in [
        DetectionInfo(
            "DNS-LONG-LABEL", "Very long DNS label", "low",
            "A queried name has a label close to the 63-byte limit. Tunnels and data exfiltration over DNS pack payload into long labels.",
            "Some CDNs, DKIM selectors, anti-spam lookups and service-discovery names use long labels. Check the base domain before acting.",
        ),
        DetectionInfo(
            "DNS-HIGH-ENTROPY", "High-entropy subdomains (tunneling-like)", "medium",
            "Many distinct subdomains under one base domain look random (high, evenly spread character entropy). DNS tunnels encode data as hex or base32 labels.",
            "CDN cache keys, telemetry beacons with hashes, and some security products (reputation lookups) produce random-looking names.",
        ),
        DetectionInfo(
            "DNS-NXDOMAIN-RATE", "High NXDOMAIN rate for one client", "medium",
            "Most DNS answers to this client say the name does not exist. Domain generation algorithms (DGA) cycle through names that mostly do not resolve.",
            "Typos, broken search-domain suffixes, misconfigured software, and browsers probing for captive portals can all raise NXDOMAIN counts.",
        ),
        DetectionInfo(
            "DNS-TXT-BURST", "Burst of TXT queries", "low",
            "One client sent many TXT queries in a short window. TXT records carry free text, which tunnels use for the return channel.",
            "Mail servers check SPF and DKIM via TXT; domain verification and some update systems also use TXT.",
        ),
        DetectionInfo(
            "BEACON", "Regular connection timing (beaconing)", "medium",
            "Connections from one host to one destination start at near-constant intervals. Implants call home on a timer, usually with some jitter.",
            "NTP, OS and antivirus update checks, health probes, monitoring agents and mail polling are regular by design. Allowlist them by port, IP or domain.",
        ),
        DetectionInfo(
            "PORT-SCAN", "Port scan pattern", "high",
            "One source sent connection attempts (SYN) to many ports on one target and few handshakes completed.",
            "Authorized vulnerability scanners, inventory tools, and some load balancer health checks look the same. Allowlist known scanner IPs.",
        ),
        DetectionInfo(
            "CLEARTEXT-PROTOCOL", "Cleartext protocol in use", "medium",
            "A protocol that sends credentials without encryption (FTP, Telnet, POP3, IMAP) was seen on its standard port, confirmed by its banner or commands.",
            "Lab gear, legacy devices and anonymous FTP mirrors still use these. Severity rises to high when a login command was seen; the value is never stored.",
        ),
        DetectionInfo(
            "TLS-SUSPICIOUS-TLD", "TLS SNI under a watched TLD", "medium",
            "A TLS ClientHello named a server under a top-level domain on the watch list. The default list is illustrative, not threat intelligence; .invalid is reserved and should never appear in real traffic.",
            "Many legitimate sites use these TLDs. Treat this as a lead to look at, not a verdict. Edit suspicious_tlds to match your policy.",
        ),
    ]
}


@dataclass
class Finding:
    id: str
    severity: str
    subject: str
    detail: str
    evidence: dict = field(default_factory=dict)
    first_ts: float | None = None

    @property
    def info(self) -> DetectionInfo:
        return DETECTIONS[self.id]

    def to_dict(self) -> dict:
        i = self.info
        return {
            "id": self.id, "severity": self.severity, "title": i.title, "subject": self.subject, "detail": self.detail,
            "explanation": i.what, "false_positives": i.false_positives, "evidence": self.evidence, "first_ts": self.first_ts,
        }


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def base_domain(name: str) -> str:
    labels = [x for x in name.lower().strip(".").split(".") if x]
    return ".".join(labels[-2:]) if labels else "."


def subdomain_part(name: str) -> str:
    labels = [x for x in name.lower().strip(".").split(".") if x]
    return "".join(labels[:-2])


def _suffix_match(name: str, suffixes: tuple[str, ...]) -> str | None:
    n = name.lower().rstrip(".")
    for s in suffixes:
        s = s.lower().strip(".")
        if n == s or n.endswith("." + s):
            return s
    return None


# --- DNS -----------------------------------------------------------------


def detect_dns(events: list[DnsEvent], cfg: Config) -> list[Finding]:
    out: list[Finding] = []
    queries = [e for e in events if not e.response]
    by_base: dict[str, list[DnsEvent]] = defaultdict(list)
    for q in queries:
        by_base[base_domain(q.name)].append(q)

    for base, qs in sorted(by_base.items()):
        longest = max(qs, key=lambda q: max((len(x) for x in q.name.split(".")), default=0))
        top = max((len(x) for x in longest.name.split(".")), default=0)
        if top >= cfg.long_label_min:
            n_long = sum(1 for q in qs if max((len(x) for x in q.name.split(".")), default=0) >= cfg.long_label_min)
            out.append(Finding(
                "DNS-LONG-LABEL", "low", base,
                f"{n_long} queries under {base} had a label of {cfg.long_label_min}+ characters (longest {top}).",
                {"longest_label": top, "queries": n_long, "example": longest.name[:120], "clients": sorted({q.client for q in qs})},
                min(q.ts for q in qs),
            ))
        subs = sorted({subdomain_part(q.name) for q in qs})
        subs = [s for s in subs if len(s) >= cfg.entropy_min_sub_len]
        if len(subs) >= cfg.entropy_min_names:
            joined = "".join(subs)
            h = shannon(joined)
            distinct = len(set(joined))
            norm = h / math.log2(distinct) if distinct > 1 else 0.0
            if h >= cfg.entropy_min_bits and norm >= cfg.entropy_min_norm:
                out.append(Finding(
                    "DNS-HIGH-ENTROPY", "medium", base,
                    f"{len(subs)} distinct long subdomains under {base}; character entropy {h:.2f} bits, {norm:.2f} of the maximum for {distinct} symbols.",
                    {"distinct_names": len(subs), "entropy_bits": round(h, 3), "normalized": round(norm, 3), "alphabet": distinct,
                     "example": max(subs, key=len)[:120], "clients": sorted({q.client for q in qs})},
                    min(q.ts for q in qs),
                ))

    by_client: dict[str, list[DnsEvent]] = defaultdict(list)
    for e in events:
        if e.response and e.rcode is not None:
            by_client[e.client].append(e)
    for client, rs in sorted(by_client.items()):
        nx = sum(1 for r in rs if r.rcode == 3)
        if len(rs) >= cfg.nxdomain_min_responses and nx / len(rs) >= cfg.nxdomain_rate:
            out.append(Finding(
                "DNS-NXDOMAIN-RATE", "medium", client,
                f"{nx} of {len(rs)} DNS answers to {client} were NXDOMAIN ({nx / len(rs):.0%}).",
                {"responses": len(rs), "nxdomain": nx, "rate": round(nx / len(rs), 3),
                 "examples": sorted({r.name for r in rs if r.rcode == 3})[:5]},
                min(r.ts for r in rs),
            ))

    txt: dict[str, list[float]] = defaultdict(list)
    for q in queries:
        if q.qtype == 16:
            txt[q.client].append(q.ts)
    for client, times in sorted(txt.items()):
        times.sort()
        best, j = 0, 0
        for i, t in enumerate(times):
            while t - times[j] > cfg.txt_burst_window:
                j += 1
            best = max(best, i - j + 1)
        if best >= cfg.txt_burst_count:
            out.append(Finding(
                "DNS-TXT-BURST", "low", client,
                f"{client} sent {best} TXT queries within {cfg.txt_burst_window:.0f} s ({len(times)} TXT queries in total).",
                {"max_in_window": best, "window_s": cfg.txt_burst_window, "total_txt": len(times)},
                times[0],
            ))
    return out


# --- Flows ----------------------------------------------------------------


def beacon_stats(starts: list[float]) -> dict | None:
    starts = sorted(starts)
    if len(starts) < 3:
        return None
    iv = [b - a for a, b in zip(starts, starts[1:], strict=False)]
    med = statistics.median(iv)
    mean = statistics.fmean(iv)
    sd = statistics.pstdev(iv)
    mad = statistics.median(abs(x - med) for x in iv)
    return {
        "connections": len(starts), "median_interval": med, "mean_interval": mean,
        "cv": sd / mean if mean else math.inf, "robust_cv": 1.4826 * mad / med if med else math.inf, "intervals": iv,
    }


def detect_beacons(flows: list[Flow], cfg: Config) -> list[Finding]:
    groups: dict[tuple, list[Flow]] = defaultdict(list)
    for f in flows:
        if f.proto in ("TCP", "UDP"):
            groups[(f.proto, f.client, f.server, f.sport)].append(f)
    out = []
    for (proto, client, server, port), fl in sorted(groups.items()):
        if len(fl) < cfg.beacon_min_connections:
            continue
        st = beacon_stats([f.first_ts for f in fl])
        if st is None or st["median_interval"] < cfg.beacon_min_interval or st["robust_cv"] > cfg.beacon_max_cv or st["cv"] > cfg.beacon_max_plain_cv:
            continue
        out.append(Finding(
            "BEACON", "medium", f"{client} -> {hostport(server, port)}/{proto.lower()}",
            f"{st['connections']} connections every {st['median_interval']:.1f} s (median); robust CV {st['robust_cv']:.3f}, plain CV {st['cv']:.3f}.",
            {"connections": st["connections"], "median_interval": round(st["median_interval"], 3), "mean_interval": round(st["mean_interval"], 3),
             "cv": round(st["cv"], 4), "robust_cv": round(st["robust_cv"], 4), "intervals": [round(x, 3) for x in st["intervals"][:500]],
             "client": client, "server": server, "port": port, "proto": proto},
            min(f.first_ts for f in fl),
        ))
    return out


def detect_scans(flows: list[Flow], cfg: Config) -> list[Finding]:
    pairs: dict[tuple[str, str], list[Flow]] = defaultdict(list)
    for f in flows:
        if f.proto == "TCP" and f.syn:
            pairs[(f.client, f.server)].append(f)
    out = []
    for (src, dst), fl in sorted(pairs.items()):
        ports = {f.sport for f in fl}
        done = sum(f.handshake for f in fl)
        ratio = done / len(fl)
        if len(ports) >= cfg.scan_min_ports and ratio <= cfg.scan_max_completion:
            open_ports = sorted({f.sport for f in fl if f.synack})
            out.append(Finding(
                "PORT-SCAN", "high", f"{src} -> {dst}",
                f"{len(fl)} SYNs to {len(ports)} ports; {done} handshakes completed ({ratio:.0%}); {len(open_ports)} ports answered SYN-ACK.",
                {"attempts": len(fl), "distinct_ports": len(ports), "completed": done, "completion_ratio": round(ratio, 3),
                 "answered_ports": open_ports[:50], "port_range": [min(ports), max(ports)]},
                min(f.first_ts for f in fl),
            ))
    return out


_CLEARTEXT = {
    21: ("FTP", re.compile(rb"^220[ -]"), re.compile(rb"^(USER|PASS) ", re.I), re.compile(rb"^PASS ", re.I)),
    23: ("Telnet", re.compile(rb"\xff[\xfb-\xfe]|login:|Password:", re.I), None, None),
    110: ("POP3", re.compile(rb"^\+OK"), re.compile(rb"^(USER|PASS|APOP) ", re.I), re.compile(rb"^(PASS|APOP) ", re.I)),
    143: ("IMAP", re.compile(rb"^\* OK"), re.compile(rb"^\S+ (LOGIN|AUTHENTICATE) ", re.I), re.compile(rb"^\S+ LOGIN ", re.I)),
}


def _printable(b: bytes) -> str:
    """First line with readable text, non-printable bytes shown as dots."""
    lines = [ln for ln in b.replace(b"\r", b"\n").split(b"\n") if any(48 <= c < 123 for c in ln)]
    line = lines[0] if lines else b
    return "".join(chr(c) if 32 <= c < 127 else "." for c in line).strip()[:80]


def detect_cleartext(flows: list[Flow], cfg: Config) -> list[Finding]:
    out = []
    for f in flows:
        sig = _CLEARTEXT.get(f.sport) if f.proto == "TCP" else None
        if not sig:
            continue
        name, server_re, client_re, cred_re = sig
        hits = [s for s in f.s2c_samples if server_re.search(s)]
        client_hit = client_re and any(client_re.search(s) for s in f.c2s_samples)
        if not hits and not client_hit:
            continue
        # Prefer a sample with readable text (Telnet often opens with option negotiation bytes).
        banner = next((s for s in hits if any(c.isalpha() for c in _printable(s))), hits[0] if hits else None)
        cred = bool(cred_re and any(cred_re.search(s) for s in f.c2s_samples))
        out.append(Finding(
            "CLEARTEXT-PROTOCOL", "high" if cred else "medium", f"{f.client} -> {hostport(f.server, f.sport)}",
            f"{name} on port {f.sport}" + (" with a login command in cleartext (value not stored)." if cred else " confirmed by banner or commands."),
            {"protocol": name, "banner": _printable(banner) if banner else None, "login_seen": cred, "packets": f.packets},
            f.first_ts,
        ))
    return out


def detect_tls(flows: list[Flow], cfg: Config) -> list[Finding]:
    by_sni: dict[str, list[Flow]] = defaultdict(list)
    for f in flows:
        if f.sni:
            by_sni[f.sni.lower().rstrip(".")].append(f)
    out = []
    for sni, fl in sorted(by_sni.items()):
        tld = sni.rsplit(".", 1)[-1]
        if tld in {t.lower().strip(".") for t in cfg.suspicious_tlds}:
            out.append(Finding(
                "TLS-SUSPICIOUS-TLD", "medium", sni,
                f"{len(fl)} TLS connection(s) asked for {sni} (TLD .{tld} is on the watch list).",
                {"tld": tld, "connections": len(fl), "clients": sorted({f.client for f in fl}),
                 "servers": sorted({f.server for f in fl}), "alpn": sorted({a for f in fl for a in f.alpn})},
                min(f.first_ts for f in fl),
            ))
    return out


# --- Driver --------------------------------------------------------------


def _suppression(fd: Finding, cfg: Config, names_for_ip: dict[str, set[str]]) -> str | None:
    ev = fd.evidence
    if fd.id == "BEACON":
        if ev["port"] in cfg.allow_ports:
            return f"allowlisted port {ev['port']}"
        if ev["server"] in cfg.allow_ips:
            return f"allowlisted ip {ev['server']}"
        for n in sorted(names_for_ip.get(ev["server"], ())):
            hit = _suffix_match(n, cfg.allow_domains)
            if hit:
                return f"allowlisted domain {hit} ({n})"
    elif fd.id.startswith("DNS-LONG") or fd.id.startswith("DNS-HIGH") or fd.id == "TLS-SUSPICIOUS-TLD":
        hit = _suffix_match(fd.subject, cfg.allow_domains)
        if hit:
            return f"allowlisted domain {hit}"
    if fd.id in ("PORT-SCAN", "DNS-NXDOMAIN-RATE", "DNS-TXT-BURST", "CLEARTEXT-PROTOCOL"):
        src = fd.subject.split(" ")[0]
        if src in cfg.allow_ips:
            return f"allowlisted ip {src}"
    return None


def run_detections(flows: list[Flow], dns_events: list[DnsEvent], cfg: Config) -> tuple[list[Finding], list[Finding]]:
    names_for_ip: dict[str, set[str]] = defaultdict(set)
    for e in dns_events:
        if e.response:
            for a in e.answers:
                names_for_ip[a].add(e.name)
    for f in flows:
        if f.sni:
            names_for_ip[f.server].add(f.sni)
    found = detect_dns(dns_events, cfg) + detect_beacons(flows, cfg) + detect_scans(flows, cfg) + detect_cleartext(flows, cfg) + detect_tls(flows, cfg)
    kept, suppressed = [], []
    for fd in found:
        why = _suppression(fd, cfg, names_for_ip)
        if why:
            fd.evidence["suppressed_by"] = why
            suppressed.append(fd)
        else:
            kept.append(fd)
    kept.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.id, f.subject))
    return kept, suppressed
