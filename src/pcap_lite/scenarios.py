"""Seeded synthetic scenarios with ground truth for evaluation and demos.

Planted scenarios contain one behaviour each detection should find. Hard
negatives look similar but are benign or allowlisted. Known-limit scenarios
are cases the detectors are expected to miss; they are reported separately.
"""

from __future__ import annotations

import base64
import random
import string
from collections.abc import Callable
from dataclasses import dataclass, field

from .detect import Config
from .generate import Record, Traffic, client_hello

CLIENT = "192.0.2.10"
CLIENT2 = "192.0.2.11"
DGA_CLIENT = "192.0.2.12"
MAIL = "192.0.2.25"
SCANNER = "192.0.2.66"
RESOLVER = "192.0.2.53"
V6_CLIENT = "2001:db8:1::10"
V6_RESOLVER = "2001:db8:1::53"
V6_WEB = "2001:db8:2::20"
WEB = ["198.51.100.20", "198.51.100.22", "198.51.100.24", "198.51.100.25", "198.51.100.26", "198.51.100.27"]
FTP_SERVER = "198.51.100.21"
TELNET_SERVER = "198.51.100.23"
SCAN_TARGET = "198.51.100.80"
NTP_SERVER = "198.51.100.123"
UPDATE_SERVER = "198.51.100.200"
C2 = "203.0.113.50"
PHISH = "203.0.113.77"

NORMAL_NAMES = ["www.shop.example", "mail.example", "news.example", "api.weather.test", "docs.example", "photos.example"]
TUNNEL_BASE = "exfil-tunnel.example"
CDN_BASE = "cdn-provider.example"
PHISH_SNI = "account-verify.invalid"
UPDATE_NAME = "updates.os-vendor.example"

EVAL_CONFIG = Config(allow_domains=("os-vendor.example",))


@dataclass
class Scenario:
    name: str
    kind: str  # planted | negative | limit
    description: str
    records: list[Record]
    expected: frozenset[tuple[str, str]] = field(default_factory=frozenset)


def background(tr: Traffic, rng: random.Random, duration: float = 1800.0) -> None:
    """Ordinary traffic: lookups then HTTPS, a little IPv6, ARP, ping and a VLAN-tagged session."""
    clients = [CLIENT, CLIENT2]
    t = rng.uniform(0, 20)
    while t < duration:
        client = rng.choice(clients)
        i = rng.randrange(len(NORMAL_NAMES))
        name, server = NORMAL_NAMES[i], WEB[i]
        tr.dns(t, client, RESOLVER, name, "A", answers=[(1, server)])
        hello = client_hello(name, ["h2", "http/1.1"], rng)
        tr.tcp_session(t + 0.05, client, server, 443, [("c", hello), ("s", bytes(rng.getrandbits(8) for _ in range(300)))])
        t += rng.expovariate(1 / 45)
    for k in range(4):
        tv = rng.uniform(0, duration)
        tr.dns(tv, V6_CLIENT, V6_RESOLVER, "docs.example", "AAAA", answers=[(28, V6_WEB)])
        tr.tcp_session(tv + 0.05, V6_CLIENT, V6_WEB, 443, [("c", client_hello("docs.example", ["h2"], rng))])
        tr.ping(rng.uniform(0, duration), V6_CLIENT, V6_WEB, k)
    for k in range(3):
        tr.arp(rng.uniform(0, duration), CLIENT, f"192.0.2.{1 + k}")
        tr.ping(rng.uniform(0, duration), CLIENT2, WEB[k], k)
    tr.tcp_session(rng.uniform(0, duration), CLIENT2, WEB[2], 80, [("c", b"GET / HTTP/1.1\r\nHost: news.example\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\n\r\n")], vlans=(20,))
    tr.dns(rng.uniform(0, duration), CLIENT, RESOLVER, "wwww.shop.example", "A", rcode=3)


def _b32(rng: random.Random, n: int) -> str:
    raw = bytes(rng.getrandbits(8) for _ in range(n))
    return base64.b32encode(raw).decode().rstrip("=").lower()


def plant_dns_tunnel(tr: Traffic, rng: random.Random) -> set:
    use_hex = rng.random() < 0.5
    t = rng.uniform(100, 400)
    for seq in range(60):
        if use_hex:
            chunk = bytes(rng.getrandbits(8) for _ in range(28)).hex()
        else:
            chunk = _b32(rng, 35)[:56]
        name = f"{chunk}.{seq:04x}.d.{TUNNEL_BASE}"
        tr.dns(t, CLIENT, RESOLVER, name, "TXT", answers=[(16, _b32(rng, 20))])
        t += rng.uniform(0.3, 1.2)
    return {("DNS-LONG-LABEL", TUNNEL_BASE), ("DNS-HIGH-ENTROPY", TUNNEL_BASE), ("DNS-TXT-BURST", CLIENT)}


def plant_dga(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(100, 400)
    for _ in range(40):
        name = "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(10, 16))) + rng.choice([".test", ".example"])
        tr.dns(t, DGA_CLIENT, RESOLVER, name, "A", rcode=3)
        t += rng.uniform(0.5, 3)
    tr.dns(t, DGA_CLIENT, RESOLVER, "news.example", "A", answers=[(1, WEB[2])])
    return {("DNS-NXDOMAIN-RATE", DGA_CLIENT)}


def _beacon(tr: Traffic, rng: random.Random, period: float, jitter: float, count: int, server: str = C2) -> None:
    t0 = rng.uniform(30, 90)
    for k in range(count):
        t = t0 + k * period + rng.uniform(-jitter, jitter)
        tr.tcp_session(t, CLIENT, server, 443, [("c", client_hello("cdn-sync.example", ["http/1.1"], rng)), ("s", bytes(64))])


def plant_beacon(tr: Traffic, rng: random.Random) -> set:
    _beacon(tr, rng, 60.0, 3.0, 30)
    return {("BEACON", f"{CLIENT} -> {C2}:443/tcp")}


def plant_scan(tr: Traffic, rng: random.Random) -> set:
    ports = sorted(set(rng.sample(range(1, 1025), 150)) | {22, 80, 443})
    t = rng.uniform(200, 600)
    for p in ports:
        tr.syn_probe(t, SCANNER, SCAN_TARGET, p, open_port=p in (22, 80, 443))
        t += rng.uniform(0.002, 0.02)
    return {("PORT-SCAN", f"{SCANNER} -> {SCAN_TARGET}")}


def plant_cleartext(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(100, 900)
    tr.tcp_session(t, CLIENT, FTP_SERVER, 21, [
        ("s", b"220 ftp.files.example FTP server ready\r\n"), ("c", b"USER demo\r\n"), ("s", b"331 Password required\r\n"),
        ("c", b"PASS not-a-real-secret\r\n"), ("s", b"230 Login successful\r\n"), ("c", b"QUIT\r\n"), ("s", b"221 Bye\r\n"),
    ])
    tr.tcp_session(t + 40, CLIENT2, TELNET_SERVER, 23, [
        ("s", b"\xff\xfd\x18\xff\xfd\x20\xff\xfb\x01"), ("c", b"\xff\xfc\x18\xff\xfc\x20"), ("s", b"\r\nrouter.lab.test login: "),
    ])
    return {("CLEARTEXT-PROTOCOL", f"{CLIENT} -> {FTP_SERVER}:21"), ("CLEARTEXT-PROTOCOL", f"{CLIENT2} -> {TELNET_SERVER}:23")}


def plant_tls_tld(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(100, 900)
    tr.dns(t, CLIENT2, RESOLVER, PHISH_SNI, "A", answers=[(1, PHISH)])
    tr.tcp_session(t + 0.05, CLIENT2, PHISH, 443, [("c", client_hello(PHISH_SNI, ["h2", "http/1.1"], rng)), ("s", bytes(200))])
    return {("TLS-SUSPICIOUS-TLD", PHISH_SNI)}


def negative_regular_services(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(5, 30)
    while t < 3600:
        ntp = b"\x23" + bytes(47)
        sport = rng.randint(40000, 60000)
        tr.udp(t, CLIENT, NTP_SERVER, sport, 123, ntp)
        tr.udp(t + 0.01, NTP_SERVER, CLIENT, 123, sport, b"\x24" + bytes(47))
        t += 64 + rng.uniform(-0.5, 0.5)
    tr.dns(10, CLIENT2, RESOLVER, UPDATE_NAME, "A", answers=[(1, UPDATE_SERVER)])
    for k in range(12):
        t = 20 + k * 300 + rng.uniform(-2, 2)
        tr.tcp_session(t, CLIENT2, UPDATE_SERVER, 443, [("c", client_hello(UPDATE_NAME, ["http/1.1"], rng)), ("s", bytes(120))])
    return set()


CDN_WORDS = ["static", "content", "delivery", "assets", "images", "thumbnails", "cache", "edge", "node", "media", "video", "segments", "europe", "west", "east", "north"]


def negative_cdn_names(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(50, 500)
    for k in range(30):
        words = rng.sample(CDN_WORDS, 5)
        label = "-".join(words)[:44].strip("-")
        name = f"{label}-{k % 4 + 1:02d}.edge.{CDN_BASE}"
        tr.dns(t, CLIENT, RESOLVER, name, "A", answers=[(1, WEB[0])])
        t += rng.uniform(2, 20)
    return set()


def negative_busy_web(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(5, 60)
    for _ in range(40):
        tr.tcp_session(t, CLIENT, WEB[3], 443, [("c", client_hello("www.shop.example", ["h2"], rng)), ("s", bytes(500))])
        t += rng.expovariate(1 / 30)
    for port in (443, 8443, 80):
        tr.tcp_session(t + port / 100, CLIENT, WEB[4], port, [("c", b"x" * 20)])
    for k in range(20):
        name = NORMAL_NAMES[k % len(NORMAL_NAMES)] if k % 10 else f"typo{k}.shop.example"
        rc = 0 if k % 10 else 3
        tr.dns(rng.uniform(0, 1800), CLIENT, RESOLVER, name, "A", rcode=rc, answers=[(1, WEB[0])])
    return set()


def negative_mail_txt(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(5, 60)
    for k in range(30):
        tr.dns(t, MAIL, RESOLVER, f"sender{k}.example", "TXT", answers=[(16, "v=spf1 -all")])
        t += rng.uniform(20, 90)
    return set()


def limit_jittery_beacon(tr: Traffic, rng: random.Random) -> set:
    _beacon(tr, rng, 60.0, 30.0, 30, server="203.0.113.51")
    return {("BEACON", f"{CLIENT} -> 203.0.113.51:443/tcp")}


WORDS = ["apple", "river", "stone", "cloud", "maple", "tiger", "lemon", "piano", "candle", "forest", "garden", "silver"]


def limit_wordy_tunnel(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(100, 400)
    for _ in range(60):
        label = "-".join(rng.choice(WORDS) for _ in range(4))
        tr.dns(t, CLIENT, RESOLVER, f"{label}.w.word-tunnel.example", "A", answers=[(1, "203.0.113.9")])
        t += rng.uniform(2, 8)
    return {("DNS-HIGH-ENTROPY", "word-tunnel.example")}


def limit_slow_scan(tr: Traffic, rng: random.Random) -> set:
    t = rng.uniform(10, 100)
    for p in rng.sample(range(1, 1025), 10):
        tr.syn_probe(t, SCANNER, "198.51.100.81", p, open_port=False)
        t += rng.uniform(60, 120)
    return {("PORT-SCAN", f"{SCANNER} -> 198.51.100.81")}


def limit_ftp_alt_port(tr: Traffic, rng: random.Random) -> set:
    tr.tcp_session(rng.uniform(100, 900), CLIENT, "198.51.100.31", 2121, [
        ("s", b"220 alt.files.example FTP ready\r\n"), ("c", b"USER demo\r\n"), ("c", b"PASS not-a-real-secret\r\n"),
    ])
    return {("CLEARTEXT-PROTOCOL", f"{CLIENT} -> 198.51.100.31:2121")}


def limit_split_hello(tr: Traffic, rng: random.Random) -> set:
    hello = client_hello("split-hello.invalid", ["h2"], rng)
    tr.tcp_session(rng.uniform(100, 900), CLIENT2, "203.0.113.78", 443, [("c", hello[:40]), ("c", hello[40:])])
    return {("TLS-SUSPICIOUS-TLD", "split-hello.invalid")}


SCENARIOS: dict[str, tuple[str, str, Callable[[Traffic, random.Random], set]]] = {
    "dns_tunnel": ("planted", "Hex or base32 chunks in long labels, sent as TXT queries to one base domain.", plant_dns_tunnel),
    "dga_nxdomain": ("planted", "One client looks up 40 random names; nearly all are NXDOMAIN.", plant_dga),
    "beacon": ("planted", "HTTPS connection to one address every 60 s with +/-3 s jitter, 30 times.", plant_beacon),
    "syn_scan": ("planted", "Half-open SYN scan of about 150 ports on one host; 3 ports answer.", plant_scan),
    "cleartext": ("planted", "FTP login and a Telnet login prompt on their standard ports.", plant_cleartext),
    "tls_tld": ("planted", "TLS ClientHello with SNI under .invalid, on the default watch list.", plant_tls_tld),
    "hn_regular_services": ("negative", "NTP every 64 s and OS update checks every 300 s; port 123 and the update domain are allowlisted.", negative_regular_services),
    "hn_cdn_names": ("negative", "30 long but wordy CDN names under one base domain.", negative_cdn_names),
    "hn_busy_web": ("negative", "Many HTTPS sessions to one server at random times, a few ports, two typo NXDOMAINs.", negative_busy_web),
    "hn_mail_txt": ("negative", "A mail server doing SPF TXT lookups spread across 30 minutes.", negative_mail_txt),
    "limit_jittery_beacon": ("limit", "Beacon with +/-50% jitter: outside the CV threshold, expected miss.", limit_jittery_beacon),
    "limit_wordy_tunnel": ("limit", "Tunnel that encodes data as dictionary words: low entropy, expected miss.", limit_wordy_tunnel),
    "limit_slow_scan": ("limit", "10 ports probed over 15 minutes: below the port threshold, expected miss.", limit_slow_scan),
    "limit_ftp_alt_port": ("limit", "FTP on port 2121: only standard ports are checked, expected miss.", limit_ftp_alt_port),
    "limit_split_hello": ("limit", "ClientHello split over two TCP segments: no reassembly, SNI missed.", limit_split_hello),
}


def build(name: str, seed: int = 0, with_background: bool = True) -> Scenario:
    kind, desc, fn = SCENARIOS[name]
    rng = random.Random(f"{name}:{seed}")
    tr = Traffic(seed=rng.randint(0, 2**31))
    if with_background:
        background(tr, rng)
    expected = fn(tr, rng)
    return Scenario(name, kind, desc, tr.sorted_records(), frozenset(expected))


def build_demo(seed: int = 7) -> Scenario:
    """Background plus every planted and hard-negative scenario in one capture."""
    rng = random.Random(f"demo:{seed}")
    tr = Traffic(seed=seed)
    background(tr, rng)
    expected: set = set()
    for _name, (kind, _desc, fn) in SCENARIOS.items():
        if kind in ("planted", "negative"):
            expected |= fn(tr, rng)
    return Scenario("demo", "mixed", "Every planted and hard-negative scenario mixed into one capture.", tr.sorted_records(), frozenset(expected))
