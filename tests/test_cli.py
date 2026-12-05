import json

import pytest

from pcap_lite.cli import format_fixtures, main
from pcap_lite.generate import write_pcapng
from pcap_lite.reader import read_capture
from pcap_lite.scenarios import build


@pytest.fixture(scope="module")
def cap_path(tmp_path_factory):
    p = tmp_path_factory.mktemp("cap") / "scan.pcapng"
    p.write_bytes(write_pcapng(build("syn_scan", 0).records))
    return p


def test_info_text_and_json(cap_path, capsys):
    assert main(["info", str(cap_path)]) == 0
    assert "pcapng" in capsys.readouterr().out
    assert main(["info", str(cap_path), "-f", "json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["format"] == "pcapng" and d["packets"] > 100


def test_packets_limit(cap_path, capsys):
    assert main(["packets", str(cap_path), "-n", "4"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 4
    assert main(["packets", str(cap_path), "-n", "2", "-f", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2


def test_flows_csv_to_file(cap_path, tmp_path):
    out = tmp_path / "flows.csv"
    assert main(["flows", str(cap_path), "-f", "csv", "-o", str(out)]) == 0
    assert out.read_text().startswith("proto,client,")


def test_dns_json(cap_path, capsys):
    assert main(["dns", str(cap_path), "-f", "json"]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), list)


def test_triage_formats_and_fail_on(cap_path, tmp_path, capsys):
    assert main(["triage", str(cap_path)]) == 0
    assert "PORT-SCAN" in capsys.readouterr().out
    assert main(["triage", str(cap_path), "--fail-on", "high"]) == 1
    capsys.readouterr()
    html = tmp_path / "r.html"
    assert main(["triage", str(cap_path), "-f", "html", "-o", str(html)]) == 0
    assert html.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert main(["triage", str(cap_path), "--allow-ip", "192.0.2.66", "--fail-on", "low", "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_triage_config_file(cap_path, tmp_path, capsys):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"scan_min_ports": 10000}))
    assert main(["triage", str(cap_path), "--config", str(cfg), "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []
    cfg.write_text(json.dumps({"bogus": 1}))
    assert main(["triage", str(cap_path), "--config", str(cfg)]) == 2


def test_unsupported_format(cap_path, capsys):
    assert main(["info", str(cap_path), "-f", "csv"]) == 2
    assert "does not support" in capsys.readouterr().err


def test_missing_and_bad_files(tmp_path, capsys):
    assert main(["info", str(tmp_path / "nope.pcap")]) == 2
    junk = tmp_path / "junk.pcap"
    junk.write_bytes(b"not a capture at all")
    assert main(["triage", str(junk)]) == 2
    assert "bad-magic" in capsys.readouterr().err


def test_generate_writes_manifest(tmp_path, capsys):
    assert main(["generate", str(tmp_path), "--seed", "3"]) == 0
    m = json.loads((tmp_path / "manifest.json").read_text())
    names = {f["file"] for f in m["files"]}
    assert "beacon.pcapng" in names and "fmt-pcap-be-ns.pcap" in names
    for f in m["files"]:
        cap = read_capture((tmp_path / f["file"]).read_bytes())
        assert cap.ok and not cap.issues and cap.packets


def test_generate_single_scenario_pcap(tmp_path, capsys):
    assert main(["generate", str(tmp_path), "--scenario", "beacon", "--container", "pcap"]) == 0
    assert (tmp_path / "beacon.pcap").exists() and not (tmp_path / "dns_tunnel.pcap").exists()
    assert main(["generate", str(tmp_path), "--scenario", "nope"]) == 2


def test_format_fixtures_cover_variants():
    fx = format_fixtures()
    caps = {k: read_capture(v) for k, v in fx.items()}
    assert caps["fmt-pcapng-two-sections.pcapng"].sections == 2
    assert caps["fmt-pcap-snaplen96.pcap"].summary()["truncated_packets"] == 4
    assert caps["fmt-pcapng-unknown-block.pcapng"].skipped_blocks
    assert len({c.byte_order for c in caps.values()}) == 3


def test_eval_cli(capsys):
    assert main(["eval", "--runs", "1", "-f", "json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert all(r["recall"] == 1.0 and r["precision"] == 1.0 for r in d["per_detection"])
    assert {lim["scenario"] for lim in d["limits"]} >= {"limit_split_hello", "limit_slow_scan"}


def test_demo_cli(tmp_path, capsys):
    assert main(["demo", "--outdir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "planted 9, found 9, unexpected 0" in out
    assert (tmp_path / "demo-report.html").exists() and (tmp_path / "demo.pcapng").exists()


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "pcap-lite" in capsys.readouterr().out
