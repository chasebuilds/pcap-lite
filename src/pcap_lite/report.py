"""Output renderers: text, JSON, CSV, Markdown and a self-contained HTML report."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import UTC, datetime

from .analysis import Analysis
from .detect import DETECTIONS
from .evaluate import EvalResult
from .flows import CSV_FIELDS, hostport

MAX_HTML_ROWS = 400


def _ts(t: float | None) -> str:
    if t is None:
        return "-"
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


# --- capture info --------------------------------------------------------


def info_dict(a: Analysis) -> dict:
    s = a.capture.summary()
    s["source"] = a.source
    s["stats"] = a.stats
    return s


def info_text(a: Analysis) -> str:
    s = info_dict(a)
    lines = [
        f"file        {a.source or '-'} ({s['file_size']} bytes)",
        f"format      {s['format']} {s['version']}  byte order {s['byte_order'] or '-'}  timestamps {s['ts_precision'] or '-'}",
        f"sections    {s['sections']}  interfaces {len(s['interfaces'])}  linktypes {','.join(map(str, s['linktypes'])) or '-'}  snaplen {s['snaplen']}",
        f"packets     {s['packets']} ({s['truncated_packets']} truncated by snaplen)",
        f"time        {_ts(s['first_ts'])} to {_ts(s['last_ts'])} ({s['duration']:.3f} s)",
        f"protocols   {', '.join(f'{k} {v}' for k, v in a.stats['protocols'].items()) or '-'}",
        f"checks      {a.stats['ip_checksum_errors']} bad IPv4 checksums, {a.stats['fragments']} fragments, {a.stats['vlan_tagged']} VLAN-tagged",
    ]
    if s["skipped_blocks"]:
        lines.append(f"skipped     {', '.join(f'{k} x{v}' for k, v in s['skipped_blocks'].items())}")
    for i in a.capture.issues:
        lines.append(f"issue       @{i.offset} {i.code}: {i.message}")
    return "\n".join(lines) + "\n"


# --- packets ---------------------------------------------------------------


def packets_text(a: Analysis, limit: int | None = None) -> str:
    rows = []
    t0 = next((p.ts for p in a.capture.packets if p.has_ts), 0.0)
    for p, d in list(zip(a.capture.packets, a.decoded, strict=True))[: limit or None]:
        rel = f"{p.ts - t0:12.6f}" if p.has_ts else "           -"
        trunc = f" (cap {p.caplen}/{p.origlen})" if p.truncated else ""
        issues = f" !{','.join(d.issues)}" if d.issues else ""
        rows.append(f"{p.index + 1:6d} {rel} {d.summary()}{trunc}{issues}")
    return "\n".join(rows) + "\n"


def packets_dicts(a: Analysis, limit: int | None = None) -> list[dict]:
    out = []
    for p, d in list(zip(a.capture.packets, a.decoded, strict=True))[: limit or None]:
        out.append({
            "index": p.index + 1, "ts": p.ts if p.has_ts else None, "caplen": p.caplen, "origlen": p.origlen,
            "summary": d.summary(), "proto": d.l4, "src": d.src, "dst": d.dst, "sport": d.sport, "dport": d.dport,
            "flags": d.flags or None, "vlans": d.vlans, "issues": d.issues, "tcp_options": d.tcp_options or None,
            "sni": d.tls.sni if d.tls else None, "alpn": d.tls.alpn if d.tls else None,
        })
    return out


# --- flows -------------------------------------------------------------------


def flows_text(a: Analysis) -> str:
    rows = [f"{'proto':6} {'client':28} {'server':28} {'pkts':>6} {'bytes':>9} {'dur s':>9}  state"]
    for f in sorted(a.flows, key=lambda f: -f.bytes):
        rows.append(
            f"{f.proto:6} {hostport(f.client, f.cport):28} {hostport(f.server, f.sport):28} {f.packets:6d} {f.bytes:9d} {f.duration:9.3f}  {f.state}"
            + (f"  sni={f.sni}" if f.sni else "")
        )
    rows.append("")
    rows.append("top talkers (bytes sent)")
    for t in a.talkers():
        rows.append(f"  {t['ip']:28} {t['bytes_sent']:10d} B  {t['packets_sent']:6d} pkts  {t['flows']:4d} flows")
    return "\n".join(rows) + "\n"


def flows_csv(a: Analysis) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for f in a.flows:
        w.writerow(f.to_dict())
    return buf.getvalue()


# --- dns -----------------------------------------------------------------------


def dns_text(a: Analysis) -> str:
    rows = []
    for e in a.dns:
        if e.response:
            ans = ", ".join(e.answers[:3]) or "-"
            rows.append(f"{_ts(e.ts)} {e.client:24} < {e.type_name:5} {e.name}  {e.to_dict()['rcode']}  {ans}")
        else:
            rows.append(f"{_ts(e.ts)} {e.client:24} > {e.type_name:5} {e.name}")
    return "\n".join(rows) + "\n"


# --- triage ----------------------------------------------------------------


def triage_dict(a: Analysis) -> dict:
    return {
        "source": a.source,
        "capture": a.capture.summary(),
        "stats": a.stats,
        "findings": [f.to_dict() for f in a.findings],
        "suppressed": [f.to_dict() for f in a.suppressed],
        "top_talkers": a.talkers(),
        "config": a.config.to_dict(),
    }


def triage_text(a: Analysis) -> str:
    lines = [f"pcap-lite triage: {a.source or 'capture'}  ({len(a.capture.packets)} packets, {len(a.flows)} flows)", ""]
    if not a.findings:
        lines.append("No findings.")
    for f in a.findings:
        lines += [f"[{f.severity.upper():6}] {f.id}  {f.subject}", f"         {f.detail}", f"         why: {f.info.what}", f"         false positives: {f.info.false_positives}", ""]
    if a.suppressed:
        lines.append(f"Suppressed by allowlist: {len(a.suppressed)}")
        for f in a.suppressed:
            lines.append(f"  {f.id}  {f.subject}  ({f.evidence.get('suppressed_by')})")
    if a.capture.issues:
        lines.append("")
        lines.append(f"Parser issues: {len(a.capture.issues)} (see `pcap-lite info`)")
    return "\n".join(lines).rstrip() + "\n"


def _md_cell(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def triage_markdown(a: Analysis) -> str:
    s = a.capture.summary()
    out = [
        f"# pcap-lite triage: {_md_cell(a.source or 'capture')}", "",
        f"- Format: {s['format']} {s['version']}, {s['byte_order']} endian, {s['ts_precision']} timestamps",
        f"- Packets: {s['packets']}, flows: {len(a.flows)}, DNS messages: {len(a.dns)}",
        f"- Time: {_ts(s['first_ts'])} to {_ts(s['last_ts'])} ({s['duration']:.1f} s)", "",
        "## Findings", "",
    ]
    if a.findings:
        out += ["| Severity | Detection | Subject | Detail |", "|---|---|---|---|"]
        out += [f"| {f.severity} | {f.id} | {_md_cell(f.subject)} | {_md_cell(f.detail)} |" for f in a.findings]
    else:
        out.append("No findings.")
    if a.suppressed:
        out += ["", "### Suppressed by allowlist", "", "| Detection | Subject | Reason |", "|---|---|---|"]
        out += [f"| {f.id} | {_md_cell(f.subject)} | {_md_cell(f.evidence.get('suppressed_by'))} |" for f in a.suppressed]
    out += ["", "## Top talkers", "", "| IP | Bytes sent | Packets | Flows |", "|---|---:|---:|---:|"]
    out += [f"| {t['ip']} | {t['bytes_sent']} | {t['packets_sent']} | {t['flows']} |" for t in a.talkers()]
    out += ["", "## Detections used", ""]
    out += [f"- **{d.id}** ({d.severity}): {d.what} False positives: {d.false_positives}" for d in DETECTIONS.values()]
    return "\n".join(out) + "\n"


# --- eval ------------------------------------------------------------------


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


def eval_text(r: EvalResult) -> str:
    lines = [f"seeds: {r.seeds[0]}..{r.seeds[-1]} ({len(r.seeds)})", "", f"{'detection':22} {'TP':>4} {'FP':>4} {'FN':>4} {'precision':>10} {'recall':>8}"]
    for row in r.per_detection():
        lines.append(f"{row['detection']:22} {row['tp']:4d} {row['fp']:4d} {row['fn']:4d} {_pct(row['precision']):>10} {_pct(row['recall']):>8}")
    lines += ["", "scenarios (exact match of findings to ground truth)"]
    for s in r.scenarios():
        lines.append(f"  {s['kind']:9} {s['scenario']:22} {s['exact']}/{s['runs']}")
    lines += ["", "known limits (expected misses; caught = detector found it anyway)"]
    for lim in r.limits():
        lines.append(f"  {lim['scenario']:22} caught {lim['caught']}/{lim['runs']}  {lim['description']}")
    return "\n".join(lines) + "\n"


def eval_markdown(r: EvalResult) -> str:
    out = [f"Seeds {r.seeds[0]} to {r.seeds[-1]} ({len(r.seeds)} runs per scenario).", "",
           "| Detection | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|"]
    out += [f"| {x['detection']} | {x['tp']} | {x['fp']} | {x['fn']} | {_pct(x['precision'])} | {_pct(x['recall'])} |" for x in r.per_detection()]
    out += ["", "| Known-limit scenario | Caught | Description |", "|---|---:|---|"]
    out += [f"| {x['scenario']} | {x['caught']}/{x['runs']} | {x['description']} |" for x in r.limits()]
    return "\n".join(out) + "\n"


# --- HTML -----------------------------------------------------------------


def beacon_svg(intervals: list[float], median: float, label: str) -> str:
    """Inline SVG: one dot per inter-arrival interval, median line and a +/-15% band."""
    w, h, pl, pr, pt, pb = 640, 220, 48, 14, 14, 30
    if not intervals:
        return ""
    hi = max(max(intervals), median * 1.3) * 1.08
    n = len(intervals)
    def x(i: int) -> float:
        return pl + (w - pl - pr) * (i / max(n - 1, 1))
    def y(v: float) -> float:
        return pt + (h - pt - pb) * (1 - v / hi)
    parts = [f'<svg class="bchart" viewBox="0 0 {w} {h}" role="img" aria-label="{html.escape(label)}">']
    parts.append(f'<rect class="band" x="{pl}" y="{y(median * 1.15):.1f}" width="{w - pl - pr}" height="{y(median * 0.85) - y(median * 1.15):.1f}"/>')
    for k in range(5):
        v = hi * k / 4
        parts.append(f'<line class="grid" x1="{pl}" x2="{w - pr}" y1="{y(v):.1f}" y2="{y(v):.1f}"/>')
        parts.append(f'<text class="ax" x="{pl - 6}" y="{y(v) + 4:.1f}" text-anchor="end">{v:.0f}s</text>')
    parts.append(f'<line class="med" x1="{pl}" x2="{w - pr}" y1="{y(median):.1f}" y2="{y(median):.1f}"/>')
    pts = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(intervals))
    parts.append(f'<polyline class="trace" points="{pts}"/>')
    for i, v in enumerate(intervals):
        parts.append(f'<circle class="dot" cx="{x(i):.1f}" cy="{y(v):.1f}" r="3.5"><title>interval {i + 1}: {v:.2f} s</title></circle>')
    parts.append(f'<text class="ax" x="{pl}" y="{h - 8}">1</text><text class="ax" x="{w - pr}" y="{h - 8}" text-anchor="end">{n}</text>')
    parts.append(f'<text class="ax" x="{(w + pl) / 2:.0f}" y="{h - 8}" text-anchor="middle">interval number (gap between connection starts)</text>')
    parts.append("</svg>")
    return "".join(parts)


def html_data(a: Analysis) -> dict:
    s = a.capture.summary()
    findings = [f.to_dict() for f in a.findings]
    suppressed = [f.to_dict() for f in a.suppressed]
    for fd in findings + suppressed:
        ev = fd["evidence"]
        if fd["id"] == "BEACON" and ev.get("intervals"):
            fd["svg"] = beacon_svg(ev["intervals"], ev["median_interval"], f"Beacon timing for {fd['subject']}")
            ev = dict(ev)
            ev["intervals"] = f"{len(fd['evidence']['intervals'])} values (chart)"
            fd["evidence"] = ev
    flows = sorted(a.flows, key=lambda f: -f.bytes)
    return {
        "source": a.source or "capture",
        "capture": s,
        "stats": a.stats,
        "talkers": a.talkers(8),
        "findings": findings,
        "suppressed": suppressed,
        "flows": [f.to_dict() for f in flows[:MAX_HTML_ROWS]],
        "flows_total": len(a.flows),
        "dns": [e.to_dict() for e in a.dns[:MAX_HTML_ROWS]],
        "dns_total": len(a.dns),
        "detections": [{"id": d.id, "title": d.title, "severity": d.severity, "what": d.what, "fp": d.false_positives} for d in DETECTIONS.values()],
        "time": [_ts(s["first_ts"]), _ts(s["last_ts"])],
    }


def render_html(a: Analysis, title: str | None = None) -> str:
    data = json.dumps(html_data(a), separators=(",", ":"))
    data = data.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    page_title = html.escape(title or f"pcap-lite: {a.source or 'capture'}")
    return _HTML.replace("__TITLE__", page_title).replace("__DATA__", data)


_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22); --led: #3fbf7f; --led-2: #e2a23a;
  --me: #e2583a; --good: #1f9a72; --good-bg: rgba(31, 154, 114, .14); --bad: #c8452c; --bad-bg: rgba(226, 88, 58, .14); --warn: #a8670f; --warn-bg: rgba(200, 130, 20, .15);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SF Mono", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .rack { right: 10%; top: 14%; width: 22%; height: 30%; border-radius: 6px; background: repeating-linear-gradient(180deg, #2b2622 0 34px, #3a332d 34px 38px); box-shadow: 0 10px 30px -10px rgba(0,0,0,.5) }
.room .leds { right: 12%; top: 16%; width: 14%; height: 26%; background: radial-gradient(circle, var(--led) 0 2.5px, transparent 3.5px) 0 0 / 14px 38px, radial-gradient(circle, var(--led-2) 0 2.5px, transparent 3.5px) 7px 0 / 28px 38px; animation: blink 2.4s steps(2) infinite; opacity: .9 }
@keyframes blink { 50% { opacity: .45 } }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font: inherit; font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2); border: 0 }
button.chip { cursor: pointer; display: inline-flex; align-items: center; gap: 6px }
button.chip:hover { color: var(--ink); background: var(--card-hi) }
button.chip svg { width: 14px; height: 14px }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; text-wrap: balance; overflow-wrap: anywhere }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .55 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.high { background: var(--bad-bg); color: var(--bad) }
.pill.medium { background: var(--warn-bg); color: var(--warn) }
.pill.low, .pill.info, .pill.flat { background: var(--card); color: var(--ink-2) }
.pill.good { background: var(--good-bg); color: var(--good) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 8px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 74ch }
.panel-card p:last-child { margin-bottom: 0 }
.row-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 8px; margin-bottom: 12px }
.row-head h2 { margin: 0 }

.fc { display: grid; grid-template-columns: minmax(120px, 210px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .row { display: contents }
.fc .name { font-size: 13px; padding: 4px 0; min-width: 0; overflow-wrap: anywhere }
.fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.ftrack { position: relative; height: 22px; border-radius: 6px }
.ftrack::before { content: ""; position: absolute; inset: 9px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 5px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c, var(--me)) }
.fc .val { font-size: 12px; white-space: nowrap; text-align: right }

table { width: 100%; border-collapse: collapse; font-size: 12.5px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 8px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top; overflow-wrap: anywhere }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
.scroll { overflow-x: auto }
.scroll table { min-width: 640px }
.mono { font-family: var(--f-num); font-size: 12px }

.finding { padding: 18px 20px; display: flex; flex-direction: column; gap: 10px; min-width: 0 }
.finding .top { display: flex; flex-wrap: wrap; gap: 8px; align-items: center }
.finding h3 { margin: 0; font-size: 16px; font-weight: 600 }
.finding .subj { font-family: var(--f-num); font-size: 13px; overflow-wrap: anywhere }
.finding .why { color: var(--ink-2); font-size: 13px; margin: 0 }
.finding .fp { font-size: 12.5px; color: var(--ink-2); margin: 0; padding-left: 10px; border-left: 3px solid var(--warn) }
.ev { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 2px 14px; font-size: 12px; margin: 0 }
.ev dt { color: var(--ink-3) }
.ev dd { margin: 0; font-family: var(--f-num); overflow-wrap: anywhere }
.bchart { width: 100%; height: auto; display: block; max-width: 760px }
.bchart .band { fill: var(--good-bg) }
.bchart .grid { stroke: var(--ink-3); stroke-opacity: .35; stroke-width: 1 }
.bchart .med { stroke: var(--good); stroke-width: 2; stroke-dasharray: 6 4 }
.bchart .trace { fill: none; stroke: var(--me); stroke-opacity: .35; stroke-width: 1.5 }
.bchart .dot { fill: var(--me) }
.bchart .ax { fill: var(--ink-2); font-size: 11px; font-family: var(--f-num) }
.legend { display: flex; gap: 14px; font-size: 12px; color: var(--ink-2); flex-wrap: wrap }
.legend span { display: inline-flex; align-items: center; gap: 6px }
.legend .sw { width: 14px; height: 8px; border-radius: 3px; background: var(--c) }
.steps { margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 8px; max-width: 74ch }
.empty { padding: 26px; text-align: center; color: var(--ink-2) }
.filter { font: inherit; font-size: 13px; padding: 7px 12px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card-hi); color: var(--ink); min-width: 0; width: min(100%, 260px) }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; transition: background .2s, color .2s; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible, .filter:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view, .room .leds { animation: none } .card, .dock button { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .src { display: none } }
@media (max-width: 520px) {
  .who span { display: none }
  .fc { grid-template-columns: minmax(0, 1fr) auto }
  .fc .name { grid-column: 1 / -1; margin-top: 6px }
  .tile .big { font-size: 24px }
  .dock button { padding: 9px 11px; font-size: 12.5px }
}
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="rack"></i><i class="leds"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>

<div class="app">
  <header class="bar glass">
    <div class="who"><b>PL</b><span>pcap-lite</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="midline">Offline capture triage</span></div>
    <span class="chip src num" id="srcchip"></span>
    <button class="chip" type="button" id="theme" aria-label="Switch light or dark theme"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="5"/><path d="M12 1v3M12 20v3M1 12h3M20 12h3"/></svg><span id="themelbl">Theme</span></button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>

<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="triage">Triage</button>
  <button type="button" data-view="flows">Flows</button>
  <button type="button" data-view="dns">DNS</button>
  <button type="button" data-view="about">Capture</button>
</nav>

<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById("data").textContent);
const stage = document.getElementById("stage");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const fmtB = n => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB";
const hp = (ip, p) => p == null ? ip : (String(ip).includes(":") ? "[" + ip + "]:" + p : ip + ":" + p);
const sevCount = s => D.findings.filter(f => f.severity === s).length;
document.getElementById("srcchip").textContent = D.source;
document.getElementById("midline").textContent = D.findings.length + " findings in " + D.capture.packets + " packets";

function overview() {
  const c = D.capture, dur = c.duration || 0;
  const maxB = Math.max(1, ...D.talkers.map(t => t.bytes_sent));
  const protos = Object.entries(D.stats.protocols);
  return `<div class="head"><div><h1>${esc(D.source)}</h1>
    <p class="sub">Offline triage of a ${esc(c.format)} capture (${esc(c.byte_order)} endian, ${esc(c.ts_precision)} timestamps). ${D.findings.length ? "Findings are leads to check, not verdicts." : "No detection fired on this capture."}</p></div>
    <span class="tag">${esc(D.time[0])}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Findings</span><span class="big num">${D.findings.length}</span><span class="note">${sevCount("high")} high, ${sevCount("medium")} medium, ${sevCount("low")} low</span></div>
    <div class="card lift tile"><span class="lbl">Packets</span><span class="big num">${c.packets}</span><span class="pill flat">${c.truncated_packets} cut by snaplen</span></div>
    <div class="card lift tile"><span class="lbl">Flows</span><span class="big num">${D.flows_total}</span><span class="pill flat">${D.stats.dns_messages} DNS messages</span></div>
    <div class="card lift tile"><span class="lbl">Duration</span><span class="big num">${dur >= 120 ? (dur / 60).toFixed(1) + "<small>min</small>" : dur.toFixed(1) + "<small>s</small>"}</span><span class="pill ${c.issues.length ? "medium" : "good"}">${c.issues.length} parser issues</span></div>
  </div>
  <div class="grid2">
    <section class="card panel-card"><div class="row-head"><h2>Findings by detection</h2></div>
      ${D.findings.length ? `<table><tbody>${D.findings.map(f => `<tr><td><span class="pill ${esc(f.severity)}">${esc(f.severity)}</span></td><td>${esc(f.title)}</td><td class="mono">${esc(f.subject)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">Nothing fired.</p>`}
      ${D.suppressed.length ? `<p class="note" style="margin-top:10px">${D.suppressed.length} more suppressed by the allowlist (see Triage).</p>` : ""}</section>
    <section class="card panel-card"><div class="row-head"><h2>Top talkers</h2><div class="legend"><span><i class="sw" style="--c:var(--me)"></i>bytes sent</span></div></div>
      <div class="fc">${D.talkers.map(t => `<div class="row"><div class="name num">${esc(t.ip)}<small>${t.flows} flows, ${t.packets_sent} packets</small></div>
        <div class="ftrack"><i class="fill" style="width:${(100 * t.bytes_sent / maxB).toFixed(1)}%"></i></div><div class="val num">${fmtB(t.bytes_sent)}</div></div>`).join("")}</div></section>
  </div>
  <section class="card panel-card"><h2>Protocol mix</h2><p>${protos.map(([k, v]) => `<span class="pill flat">${esc(k)} <span class="num">${v}</span></span>`).join(" ")}</p>
    <p class="note">${D.stats.ip_checksum_errors} bad IPv4 header checksums, ${D.stats.fragments} fragments, ${D.stats.vlan_tagged} VLAN-tagged frames, ${D.stats.tls_client_hellos} TLS ClientHellos.</p></section>`;
}

function evidence(ev) {
  return `<dl class="ev">${Object.entries(ev).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(Array.isArray(v) ? v.join(", ") : typeof v === "object" && v ? JSON.stringify(v) : v)}</dd>`).join("")}</dl>`;
}
function card(f, muted) {
  return `<article class="card finding ${muted ? "" : "solid-read"}">
    <div class="top"><span class="pill ${esc(f.severity)}">${esc(f.severity)}</span><span class="pill flat num">${esc(f.id)}</span>${muted ? `<span class="pill good">suppressed: ${esc(f.evidence.suppressed_by)}</span>` : ""}</div>
    <h3>${esc(f.title)}</h3><div class="subj">${esc(f.subject)}</div>
    <p>${esc(f.detail)}</p>
    ${f.svg ? `<div><div class="legend"><span><i class="sw" style="--c:var(--me)"></i>gap between connections</span><span><i class="sw" style="--c:var(--good)"></i>median, shaded +/-15%</span></div>${f.svg}</div>` : ""}
    <p class="why"><b>Why it matters.</b> ${esc(f.explanation)}</p>
    <p class="fp"><b>False positives.</b> ${esc(f.false_positives)}</p>
    ${evidence(f.evidence)}</article>`;
}
function triage() {
  return `<div class="head"><div><h1>Triage</h1><p class="sub">Each finding has a severity, the numbers that triggered it, why it matters and what else could explain it.</p></div><span class="tag">${D.findings.length} findings</span></div>
    ${D.findings.length ? D.findings.map(f => card(f, false)).join("") : `<div class="card panel-card empty">No detection fired.</div>`}
    ${D.suppressed.length ? `<h2 style="margin:10px 0 0;font-size:16px">Suppressed by allowlist</h2>${D.suppressed.map(f => card(f, true)).join("")}` : ""}`;
}

let flowQ = "", dnsQ = "";
function flowRows() {
  const q = flowQ.toLowerCase();
  return D.flows.filter(f => !q || JSON.stringify(f).toLowerCase().includes(q)).map(f => `<tr><td>${esc(f.proto)}</td><td class="mono">${esc(hp(f.client, f.client_port))}</td><td class="mono">${esc(hp(f.server, f.server_port))}</td>
    <td class="n num">${f.packets}</td><td class="n num">${fmtB(f.bytes)}</td><td class="n num">${f.duration.toFixed(2)}</td><td>${esc(f.state)}</td><td class="mono">${esc(f.sni || "")}</td></tr>`).join("");
}
function flows() {
  return `<div class="head"><div><h1>Flows</h1><p class="sub">Bidirectional 5-tuple flows, largest first. The client is whoever sent the first SYN (or the first packet).</p></div>
    <input class="filter" id="fq" type="search" placeholder="Filter flows" aria-label="Filter flows" value="${esc(flowQ)}"></div>
    <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Proto</th><th>Client</th><th>Server</th><th class="n">Pkts</th><th class="n">Bytes</th><th class="n">Dur s</th><th>State</th><th>SNI</th></tr></thead>
    <tbody id="ftb">${flowRows()}</tbody></table></div>
    <p class="note">Showing ${D.flows.length} of ${D.flows_total} flows.</p></section>`;
}
function dnsRows() {
  const q = dnsQ.toLowerCase();
  return D.dns.filter(e => !q || JSON.stringify(e).toLowerCase().includes(q)).map(e => `<tr><td class="mono">${esc(e.kind === "query" ? "Q" : "R")}</td><td class="mono">${esc(e.client)}</td><td>${esc(e.type)}</td>
    <td class="mono">${esc(e.name)}</td><td>${e.rcode ? `<span class="pill ${e.rcode === "NXDOMAIN" ? "medium" : "flat"}">${esc(e.rcode)}</span>` : ""}</td><td class="mono">${esc(e.answers.join(", "))}</td></tr>`).join("");
}
function dns() {
  return `<div class="head"><div><h1>DNS</h1><p class="sub">Queries (Q) and responses (R) over UDP port 53, first question only. Names are shown as decoded, compression pointers followed with loop protection.</p></div>
    <input class="filter" id="dq" type="search" placeholder="Filter names" aria-label="Filter DNS" value="${esc(dnsQ)}"></div>
    <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th></th><th>Client</th><th>Type</th><th>Name</th><th>Rcode</th><th>Answers</th></tr></thead>
    <tbody id="dtb">${dnsRows()}</tbody></table></div><p class="note">Showing ${D.dns.length} of ${D.dns_total} DNS messages.</p></section>`;
}
function about() {
  const c = D.capture;
  return `<div class="head"><div><h1>Capture details</h1><p class="sub">What the parser saw in the file itself, plus every detection and its known false positives.</p></div></div>
  <div class="grid2">
    <section class="card panel-card solid-read"><h2>File</h2><dl class="ev">
      <dt>format</dt><dd>${esc(c.format)} ${esc(c.version)}</dd><dt>byte order</dt><dd>${esc(c.byte_order)}</dd><dt>timestamps</dt><dd>${esc(c.ts_precision)}</dd>
      <dt>sections</dt><dd>${c.sections}</dd><dt>interfaces</dt><dd>${c.interfaces.map(i => esc(`linktype ${i.linktype}, snaplen ${i.snaplen}, ${i.resolution}${i.name ? ", " + i.name : ""}`)).join("<br>")}</dd>
      <dt>size</dt><dd>${fmtB(c.file_size)}</dd><dt>time range</dt><dd>${esc(D.time[0])} to ${esc(D.time[1])}</dd>
      <dt>skipped blocks</dt><dd>${esc(JSON.stringify(c.skipped_blocks))}</dd></dl>
      <h2 style="margin-top:14px">Parser issues</h2>${c.issues.length ? `<table><tbody>${c.issues.map(i => `<tr><td class="mono">@${i.offset}</td><td>${esc(i.code)}</td><td>${esc(i.message)}</td></tr>`).join("")}</tbody></table>` : `<p class="note">None. Every block and record parsed cleanly.</p>`}</section>
    <section class="card panel-card solid-read"><h2>Detections</h2><table><tbody>${D.detections.map(d => `<tr><td><span class="pill ${esc(d.severity)}">${esc(d.severity)}</span></td><td><b>${esc(d.title)}</b><br><span class="note">${esc(d.what)}</span></td></tr>`).join("")}</tbody></table></section>
  </div>
  <section class="card panel-card"><h2>Limits</h2><ol class="steps"><li>No TCP reassembly: a ClientHello split across segments loses its SNI.</li><li>DNS over UDP port 53 only; no DNS over TCP, DoH or DoT.</li><li>Base domain is the last two labels; there is no public suffix list.</li><li>Thresholds were tuned on generated captures only. Real networks will need their own allowlists.</li></ol></section>`;
}

const VIEWS = {overview, triage, flows, dns, about};
let current = "overview";
function bind() {
  const fq = document.getElementById("fq"), dq = document.getElementById("dq");
  if (fq) fq.addEventListener("input", () => { flowQ = fq.value; document.getElementById("ftb").innerHTML = flowRows() });
  if (dq) dq.addEventListener("input", () => { dnsQ = dq.value; document.getElementById("dtb").innerHTML = dnsRows() });
}
function show(name, keepHash) {
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  bind();
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", location.search + "#" + current) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));

/* Theme: ?theme=dark|light wins, then the saved choice, then the system setting */
const root = document.documentElement, lbl = document.getElementById("themelbl");
function effective() { return root.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light") }
function setTheme(t, save) {
  root.dataset.theme = t; lbl.textContent = t === "dark" ? "Light" : "Dark";
  if (save) { try { localStorage.setItem("pcap-lite-theme", t) } catch (_) {} }
}
let start = new URLSearchParams(location.search).get("theme");
if (!start) { try { start = localStorage.getItem("pcap-lite-theme") } catch (_) { start = null } }
if (start === "dark" || start === "light") setTheme(start, false); else lbl.textContent = effective() === "dark" ? "Light" : "Dark";
document.getElementById("theme").addEventListener("click", () => setTheme(effective() === "dark" ? "light" : "dark", true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""
