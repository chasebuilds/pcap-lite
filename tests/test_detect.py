import json

import pytest

from pcap_lite.analysis import analyze_bytes
from pcap_lite.detect import DETECTIONS, Config, base_domain, beacon_stats, shannon, subdomain_part
from pcap_lite.generate import write_pcapng
from pcap_lite.scenarios import EVAL_CONFIG, SCENARIOS, build, build_demo

PLANTED = [n for n, v in SCENARIOS.items() if v[0] == "planted"]
NEGATIVE = [n for n, v in SCENARIOS.items() if v[0] == "negative"]
LIMITS = [n for n, v in SCENARIOS.items() if v[0] == "limit"]


def run(name, seed=0, cfg=EVAL_CONFIG):
    sc = build(name, seed)
    a = analyze_bytes(write_pcapng(sc.records), cfg, name)
    return sc, a, {(f.id, f.subject) for f in a.findings}


@pytest.mark.parametrize("name", PLANTED)
@pytest.mark.parametrize("seed", [0, 1, 2])
def test_planted_scenarios_found_exactly(name, seed):
    sc, _a, got = run(name, seed)
    assert sc.expected and got == sc.expected


@pytest.mark.parametrize("name", NEGATIVE)
@pytest.mark.parametrize("seed", [0, 1, 2])
def test_hard_negatives_are_clean(name, seed):
    _sc, _a, got = run(name, seed)
    assert got == set()


@pytest.mark.parametrize("name", LIMITS)
def test_known_limits_are_missed(name):
    sc, _a, got = run(name, 0)
    assert not (sc.expected & got)


def test_regular_services_suppressed_with_reasons():
    _sc, a, _got = run("hn_regular_services", 0)
    reasons = sorted(f.evidence["suppressed_by"] for f in a.suppressed)
    assert reasons[0].startswith("allowlisted domain os-vendor.example")
    assert reasons[1] == "allowlisted port 123"


def test_update_beacon_fires_without_allowlist():
    _sc, _a, got = run("hn_regular_services", 0, Config())
    assert ("BEACON", "192.0.2.11 -> 198.51.100.200:443/tcp") in got


def test_allow_ip_suppresses_scan():
    _sc, a, got = run("syn_scan", 0, Config(allow_ips=("192.0.2.66",)))
    assert got == set()
    assert a.suppressed[0].evidence["suppressed_by"] == "allowlisted ip 192.0.2.66"


def test_suspicious_tld_configurable():
    _sc, _a, got = run("tls_tld", 0, Config(suspicious_tlds=("zip",)))
    assert got == set()
    _sc, _a, got = run("hn_busy_web", 0, Config(suspicious_tlds=("example",)))
    assert ("TLS-SUSPICIOUS-TLD", "www.shop.example") in got


def test_thresholds_change_outcome():
    _sc, _a, got = run("limit_slow_scan", 0, Config(scan_min_ports=10))
    assert ("PORT-SCAN", "192.0.2.66 -> 198.51.100.81") in got
    _sc, _a, got = run("limit_jittery_beacon", 0, Config(beacon_max_cv=0.8, beacon_max_plain_cv=1.0))
    assert ("BEACON", "192.0.2.10 -> 203.0.113.51:443/tcp") in got


def test_finding_fields_complete():
    _sc, a, _got = run("cleartext", 0)
    for f in a.findings:
        d = f.to_dict()
        for key in ("id", "severity", "title", "subject", "detail", "explanation", "false_positives", "evidence"):
            assert d[key] not in (None, "")
    ftp = next(f for f in a.findings if f.subject.endswith(":21"))
    assert ftp.severity == "high" and ftp.evidence["login_seen"] is True
    assert ftp.evidence["banner"].startswith("220 ftp.files.example")
    assert "not-a-real-secret" not in json.dumps(ftp.to_dict())
    telnet = next(f for f in a.findings if f.subject.endswith(":23"))
    assert telnet.severity == "medium" and telnet.evidence["banner"] == "router.lab.test login:"


def test_every_detection_documented():
    for d in DETECTIONS.values():
        assert d.severity in ("low", "medium", "high")
        assert len(d.what) > 40 and len(d.false_positives) > 40


def test_demo_capture_finds_all_planted():
    sc = build_demo(7)
    a = analyze_bytes(write_pcapng(sc.records), EVAL_CONFIG)
    assert {(f.id, f.subject) for f in a.findings} == set(sc.expected)
    assert len(sc.expected) == 9


def test_findings_sorted_by_severity():
    sc = build_demo(7)
    a = analyze_bytes(write_pcapng(sc.records), EVAL_CONFIG)
    ranks = [{"high": 3, "medium": 2, "low": 1}[f.severity] for f in a.findings]
    assert ranks == sorted(ranks, reverse=True)


def test_shannon_and_domain_helpers():
    assert shannon("") == 0.0
    assert shannon("aaaa") == 0.0
    assert shannon("abcd") == pytest.approx(2.0)
    assert base_domain("a.b.Tunnel.Example.") == "tunnel.example"
    assert subdomain_part("x1.y2.tunnel.example") == "x1y2"


def test_beacon_stats_robust_to_one_missed_checkin():
    starts = [i * 60.0 for i in range(20)]
    del starts[10]
    st = beacon_stats(starts)
    assert st["median_interval"] == 60.0 and st["robust_cv"] == 0.0 and st["cv"] < 0.5
    assert beacon_stats([1.0, 2.0]) is None


def test_config_from_dict_and_file(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"allow_domains": ["os-vendor.example"], "scan_min_ports": 5}))
    cfg = Config.from_file(p)
    assert cfg.allow_domains == ("os-vendor.example",) and cfg.scan_min_ports == 5
    assert Config.from_dict(cfg.to_dict()) == cfg
    with pytest.raises(ValueError):
        Config.from_dict({"nope": 1})
