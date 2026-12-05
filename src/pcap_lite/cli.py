"""Command line interface: pcap-lite info|packets|flows|dns|triage|generate|eval|demo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, report
from .analysis import Analysis, analyze
from .detect import Config
from .evaluate import run_eval
from .generate import Record, pcapng_section, write_pcap, write_pcapng
from .reader import read_capture
from .scenarios import EVAL_CONFIG, SCENARIOS, build, build_demo

FORMATS = ("text", "json", "csv", "md", "html")


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _config(args: argparse.Namespace) -> Config:
    cfg = Config.from_file(args.config) if getattr(args, "config", None) else Config()
    extra = {}
    if getattr(args, "allow_domain", None):
        extra["allow_domains"] = tuple(cfg.allow_domains) + tuple(args.allow_domain)
    if getattr(args, "allow_ip", None):
        extra["allow_ips"] = tuple(cfg.allow_ips) + tuple(args.allow_ip)
    if getattr(args, "suspicious_tld", None):
        extra["suspicious_tlds"] = tuple(args.suspicious_tld)
    return Config(**{**cfg.__dict__, **extra}) if extra else cfg


def _load(args: argparse.Namespace) -> Analysis | None:
    p = Path(args.capture)
    if not p.is_file():
        print(f"pcap-lite: no such file: {p}", file=sys.stderr)
        return None
    cap = read_capture(p.read_bytes(), max_packets=getattr(args, "max_packets", None))
    if not cap.ok:
        msg = "; ".join(f"{i.code}: {i.message}" for i in cap.issues)
        print(f"pcap-lite: not a pcap or pcapng file ({msg})", file=sys.stderr)
        return None
    return analyze(cap, _config(args), p.name)


def _json(obj: object) -> str:
    return json.dumps(obj, indent=2, default=str) + "\n"


def _unsupported(cmd: str, fmt: str) -> int:
    print(f"pcap-lite: {cmd} does not support --format {fmt}", file=sys.stderr)
    return 2


def cmd_info(args: argparse.Namespace) -> int:
    a = _load(args)
    if a is None:
        return 2
    if args.format == "json":
        _emit(_json(report.info_dict(a)), args.output)
    elif args.format == "text":
        _emit(report.info_text(a), args.output)
    else:
        return _unsupported("info", args.format)
    return 0


def cmd_packets(args: argparse.Namespace) -> int:
    a = _load(args)
    if a is None:
        return 2
    if args.format == "json":
        _emit(_json(report.packets_dicts(a, args.limit)), args.output)
    elif args.format == "text":
        _emit(report.packets_text(a, args.limit), args.output)
    else:
        return _unsupported("packets", args.format)
    return 0


def cmd_flows(args: argparse.Namespace) -> int:
    a = _load(args)
    if a is None:
        return 2
    if args.format == "csv":
        _emit(report.flows_csv(a), args.output)
    elif args.format == "json":
        _emit(_json({"flows": [f.to_dict() for f in a.flows], "top_talkers": a.talkers()}), args.output)
    elif args.format == "text":
        _emit(report.flows_text(a), args.output)
    else:
        return _unsupported("flows", args.format)
    return 0


def cmd_dns(args: argparse.Namespace) -> int:
    a = _load(args)
    if a is None:
        return 2
    if args.format == "json":
        _emit(_json([e.to_dict() for e in a.dns]), args.output)
    elif args.format == "text":
        _emit(report.dns_text(a), args.output)
    else:
        return _unsupported("dns", args.format)
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    a = _load(args)
    if a is None:
        return 2
    renderers = {
        "text": report.triage_text, "md": report.triage_markdown, "html": report.render_html,
        "json": lambda x: _json(report.triage_dict(x)), "csv": report.flows_csv,
    }
    _emit(renderers[args.format](a), args.output)
    if args.fail_on:
        from .detect import SEVERITY_RANK

        if any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in a.findings):
            return 1
    return 0


def format_fixtures(seed: int = 0) -> dict[str, bytes]:
    """Small captures in every supported container variant."""
    recs = build("cleartext", seed, with_background=False).records[:12]
    big = [Record(r.ts_ns, r.data + b"\x00" * 200) for r in recs[:4]]
    return {
        "fmt-pcap-le-us.pcap": write_pcap(recs, "<", False),
        "fmt-pcap-be-us.pcap": write_pcap(recs, ">", False),
        "fmt-pcap-le-ns.pcap": write_pcap(recs, "<", True),
        "fmt-pcap-be-ns.pcap": write_pcap(recs, ">", True),
        "fmt-pcap-snaplen96.pcap": write_pcap(big, "<", False, snaplen=96),
        "fmt-pcapng-le.pcapng": write_pcapng(recs, "<", 6),
        "fmt-pcapng-be.pcapng": write_pcapng(recs, ">", 6),
        "fmt-pcapng-ns.pcapng": write_pcapng(recs, "<", 9),
        "fmt-pcapng-bin1024.pcapng": write_pcapng(recs, ">", 0x80 | 10),
        "fmt-pcapng-spb.pcapng": write_pcapng(recs, "<", 6, use_spb=True),
        "fmt-pcapng-unknown-block.pcapng": write_pcapng(recs, "<", 6, unknown_block=True),
        "fmt-pcapng-two-sections.pcapng": pcapng_section(recs[:6], "<", 6) + pcapng_section(recs[6:], ">", 9),
    }


def cmd_generate(args: argparse.Namespace) -> int:
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    names = args.scenario or list(SCENARIOS)
    for name in names:
        if name not in SCENARIOS:
            print(f"pcap-lite: unknown scenario {name}; choose from {', '.join(SCENARIOS)}", file=sys.stderr)
            return 2
        sc = build(name, args.seed)
        data = write_pcap(sc.records, "<", False) if args.container == "pcap" else write_pcapng(sc.records)
        path = out / f"{name}.{args.container}"
        path.write_bytes(data)
        written.append({"file": path.name, "kind": sc.kind, "packets": len(sc.records), "expected": sorted(map(list, sc.expected)), "description": sc.description})
    if not args.scenario:
        for fname, data in format_fixtures(args.seed).items():
            (out / fname).write_bytes(data)
            written.append({"file": fname, "kind": "format", "packets": None, "expected": [], "description": "container format fixture"})
    (out / "manifest.json").write_text(_json({"seed": args.seed, "files": written}), encoding="utf-8", newline="\n")
    print(f"wrote {len(written)} captures and manifest.json to {out}")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    res = run_eval(range(args.seed, args.seed + args.runs))
    if args.format == "json":
        _emit(_json(res.to_dict()), args.output)
    elif args.format == "md":
        _emit(report.eval_markdown(res), args.output)
    elif args.format == "text":
        _emit(report.eval_text(res), args.output)
    else:
        return _unsupported("eval", args.format)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    sc = build_demo(args.seed)
    cap_path = out / "demo.pcapng"
    cap_path.write_bytes(write_pcapng(sc.records))
    a = analyze(read_capture(cap_path.read_bytes()), EVAL_CONFIG, cap_path.name)
    (out / "demo-report.html").write_text(report.render_html(a), encoding="utf-8", newline="\n")
    (out / "demo-triage.md").write_text(report.triage_markdown(a), encoding="utf-8", newline="\n")
    sys.stdout.write(report.triage_text(a))
    got = {(f.id, f.subject) for f in a.findings}
    print(f"\nplanted {len(sc.expected)}, found {len(got & sc.expected)}, unexpected {len(got - sc.expected)}")
    print(f"wrote {cap_path}, {out / 'demo-report.html'}, {out / 'demo-triage.md'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pcap-lite", description="Offline PCAP/PCAPNG parser and triage (stdlib only). Reads files; never captures.")
    p.add_argument("--version", action="version", version=f"pcap-lite {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def cap_cmd(name: str, help_: str, fn, default_fmt: str = "text") -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("capture", help="path to a .pcap or .pcapng file")
        sp.add_argument("-f", "--format", choices=FORMATS, default=default_fmt)
        sp.add_argument("-o", "--output", help="write to this file instead of stdout")
        sp.add_argument("--max-packets", type=int, help="stop after this many packets")
        sp.add_argument("--config", help="JSON file with detection thresholds and allowlists")
        sp.add_argument("--allow-domain", action="append", help="allowlist a domain suffix (repeatable)")
        sp.add_argument("--allow-ip", action="append", help="allowlist an IP (repeatable)")
        sp.add_argument("--suspicious-tld", action="append", help="replace the watched TLD list (repeatable)")
        sp.set_defaults(fn=fn)
        return sp

    cap_cmd("info", "file format, interfaces, counts and parser issues", cmd_info)
    pk = cap_cmd("packets", "one line per packet", cmd_packets)
    pk.add_argument("-n", "--limit", type=int, help="show at most N packets")
    cap_cmd("flows", "bidirectional flows and top talkers", cmd_flows)
    cap_cmd("dns", "DNS queries and responses", cmd_dns)
    tr = cap_cmd("triage", "run detections", cmd_triage)
    tr.add_argument("--fail-on", choices=["low", "medium", "high"], help="exit 1 if a finding at or above this severity exists")

    g = sub.add_parser("generate", help="write synthetic captures (documentation IPs only)")
    g.add_argument("outdir")
    g.add_argument("--seed", type=int, default=0)
    g.add_argument("--scenario", action="append", help="only these scenarios (repeatable); default all plus format fixtures")
    g.add_argument("--container", choices=["pcapng", "pcap"], default="pcapng")
    g.set_defaults(fn=cmd_generate)

    e = sub.add_parser("eval", help="seeded precision/recall over planted scenarios and hard negatives")
    e.add_argument("--runs", type=int, default=5)
    e.add_argument("--seed", type=int, default=0)
    e.add_argument("-f", "--format", choices=["text", "json", "md"], default="text")
    e.add_argument("-o", "--output")
    e.set_defaults(fn=cmd_eval)

    d = sub.add_parser("demo", help="generate a mixed capture, triage it and write an HTML report")
    d.add_argument("--outdir", default="pcap-lite-demo")
    d.add_argument("--seed", type=int, default=7)
    d.set_defaults(fn=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except ValueError as exc:
        print(f"pcap-lite: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
