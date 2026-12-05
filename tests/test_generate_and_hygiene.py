"""Generator safety (documentation ranges only) and repository hygiene."""

import ipaddress
import re
from pathlib import Path

import pytest

from pcap_lite.analysis import analyze_bytes
from pcap_lite.decode import inet_checksum
from pcap_lite.generate import _pseudo, write_pcapng
from pcap_lite.scenarios import SCENARIOS, build, build_demo

ROOT = Path(__file__).resolve().parents[1]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
DOC_TLDS = ("example", "test", "invalid")


@pytest.fixture(scope="module")
def demo():
    return analyze_bytes(write_pcapng(build_demo(7).records))


def test_only_documentation_addresses(demo):
    for d in demo.decoded:
        for ip in (d.src, d.dst, (d.arp or {}).get("spa"), (d.arp or {}).get("tpa")):
            if ip:
                assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip


def test_only_local_macs(demo):
    for d in demo.decoded:
        for mac in (d.eth_src, d.eth_dst):
            first = int(mac[:2], 16)
            assert mac == "ff:ff:ff:ff:ff:ff" or (first & 0x02 and not first & 0x01), mac


def test_only_reserved_domains(demo):
    names = {e.name for e in demo.dns} | {f.sni for f in demo.flows if f.sni}
    assert names
    for n in names:
        assert n.rsplit(".", 1)[-1] in DOC_TLDS, n


def test_generated_checksums_valid(demo):
    assert demo.stats["ip_checksum_errors"] == 0
    assert demo.stats["decode_issues"] == {}


def test_tcp_udp_checksums_valid():
    sc = build("cleartext", 0, with_background=False)
    from pcap_lite.decode import decode_packet

    for r in sc.records:
        d = decode_packet(r.data)
        if d.proto in (6, 17):
            ihl = (r.data[14] & 0x0F) * 4
            seg = r.data[14 + ihl :]
            assert inet_checksum(_pseudo(d.src, d.dst, d.proto, len(seg)) + seg) == 0


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenarios_deterministic(name):
    assert build(name, 4).records == build(name, 4).records


def _text_files():
    skip_dirs = {"venv", ".venv", "__pycache__", "build", "dist", "node_modules"}
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT).parts
        if any(part in skip_dirs or part.endswith(".egg-info") for part in rel):
            continue
        if any(part.startswith(".") and part not in (".github", ".gitattributes", ".gitignore") for part in rel):
            continue
        if p.is_file() and p.suffix.lower() in {".py", ".md", ".toml", ".yml", ".yaml", ".html", ".json", ".txt", ".cfg", ""}:
            yield p


def test_no_em_dashes_in_repo():
    bad = chr(0x2014)
    files = list(_text_files())
    assert any(f.name == "README.md" for f in files)
    offenders = [str(p.relative_to(ROOT)) for p in files if bad in p.read_text(encoding="utf-8", errors="replace")]
    assert offenders == []


def test_no_network_or_capture_code():
    banned = re.compile(r"^\s*(import|from)\s+(socket|urllib|http|ssl|requests|scapy|subprocess)\b", re.M)
    for p in (ROOT / "src").rglob("*.py"):
        assert not banned.search(p.read_text(encoding="utf-8")), p
