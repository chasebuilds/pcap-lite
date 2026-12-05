import csv
import io
import json
import re

import pytest

from pcap_lite import report
from pcap_lite.analysis import analyze_bytes
from pcap_lite.flows import CSV_FIELDS
from pcap_lite.generate import Traffic, client_hello, write_pcapng
from pcap_lite.scenarios import EVAL_CONFIG, build_demo


@pytest.fixture(scope="module")
def demo():
    return analyze_bytes(write_pcapng(build_demo(7).records), EVAL_CONFIG, "demo.pcapng")


def test_triage_json_roundtrip(demo):
    d = json.loads(json.dumps(report.triage_dict(demo), default=str))
    assert len(d["findings"]) == 9 and len(d["suppressed"]) == 2
    assert d["capture"]["format"] == "pcapng"


def test_flows_csv(demo):
    rows = list(csv.DictReader(io.StringIO(report.flows_csv(demo))))
    assert list(rows[0].keys()) == CSV_FIELDS
    assert len(rows) == len(demo.flows)


def test_markdown(demo):
    md = report.triage_markdown(demo)
    assert md.startswith("# pcap-lite triage: demo.pcapng")
    assert "| high | PORT-SCAN | 192.0.2.66 -> 198.51.100.80 |" in md
    assert "### Suppressed by allowlist" in md


def test_text_outputs(demo):
    assert "PORT-SCAN" in report.triage_text(demo)
    assert "format      pcapng" in report.info_text(demo)
    assert "top talkers" in report.flows_text(demo)
    assert "TXT" in report.dns_text(demo)
    assert len(report.packets_text(demo, 5).splitlines()) == 5


def test_html_self_contained(demo):
    page = report.render_html(demo)
    assert page.startswith("<!doctype html>")
    assert "http://" not in page and "https://" not in page
    assert not re.search(r"\s(src|href)\s*=", page)
    assert "@import" not in page and "<link" not in page
    assert "prefers-reduced-motion" in page
    assert 'id="theme"' in page and ':root[data-theme="dark"]' in page and "prefers-color-scheme: dark" in page
    assert "backdrop-filter" in page


def test_html_has_beacon_svg(demo):
    data = report.html_data(demo)
    beacon = next(f for f in data["findings"] if f["id"] == "BEACON")
    assert beacon["svg"].startswith("<svg") and beacon["svg"].count("<circle") == 29
    assert any("svg" in f for f in data["suppressed"])


def test_html_escapes_hostile_names():
    tr = Traffic(seed=9)
    evil = "x</script><img-onerror.invalid"
    tr.tcp_session(0, "192.0.2.10", "203.0.113.5", 443, [("c", client_hello(evil))])
    a = analyze_bytes(write_pcapng(tr.sorted_records()), source="</script><b>.pcap")
    assert a.findings[0].subject == evil
    page = report.render_html(a)
    assert page.count("</script>") == 2
    assert "<b>.pcap" not in page and "<img" not in page


def test_beacon_svg_empty():
    assert report.beacon_svg([], 0, "x") == ""


def test_eval_renderers():
    from pcap_lite.evaluate import run_eval

    r = run_eval(range(1))
    assert "DNS-HIGH-ENTROPY" in report.eval_text(r)
    md = report.eval_markdown(r)
    assert "| BEACON | 1 | 0 | 0 | 1.00 | 1.00 |" in md
