# pcap-lite

Offline PCAP and PCAPNG parser written from scratch with the Python standard library (`struct`), plus a flow table and a handful of explainable triage detections.

This is a **portfolio project**. It is not a replacement for Wireshark, Zeek or Suricata, and it is not affiliated with them or with any standards body. It has **only ever been run on captures its own generator built byte by byte**: documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), locally administered MAC addresses, and names under `.example`, `.test` and `.invalid`. The tool opens no sockets and never captures traffic.

![Overview, light theme](docs/report-light.png)

## What it does

| Area | Coverage |
|---|---|
| Classic pcap | Both byte orders, microsecond (`0xA1B2C3D4`) and nanosecond (`0xA1B23C4D`) magic, snaplen truncation flagged per packet |
| pcapng | SHB in either endianness, multiple sections (each with its own byte order), IDB with `if_tsresol` (powers of 10 and 2) and `if_name`, EPB, SPB, unknown blocks skipped and counted |
| Robustness | Never raises on truncated or corrupt input. Problems come back as structured issues with a code and a file offset (`truncated-record-data @ 4410`) |
| Decoders | Ethernet II, 802.1Q / QinQ, ARP, IPv4 (header checksum checked, fragments flagged), IPv6 (hop-by-hop, routing, destination options, fragment and AH headers skipped), TCP (flags; MSS, window scale, SACK-permitted, timestamps), UDP, ICMP, ICMPv6, DNS over UDP (questions, answers, name compression with loop protection), TLS ClientHello (SNI and ALPN only, no decryption) |
| Flows | Bidirectional 5-tuple flows: packets and bytes per direction, duration, TCP handshake / FIN / RST state, first payload samples, SNI; top talkers |
| Triage | 8 detections, each with an id, severity, the numbers that fired it, why it matters, and known false positives |
| Output | Text, JSON, CSV (flows), Markdown, and a self-contained HTML report (light and dark, no external requests) |

## Install and run

Python 3.11 or newer. No runtime dependencies.

```
pip install -e ".[dev]"
pcap-lite demo --outdir pcap-lite-demo        # builds a mixed capture, triages it, writes an HTML report
pcap-lite generate captures/                   # every scenario plus 12 container-format fixtures
pcap-lite info captures/beacon.pcapng
pcap-lite packets captures/dns_tunnel.pcapng -n 20
pcap-lite flows captures/syn_scan.pcapng -f csv -o flows.csv
pcap-lite dns captures/dga_nxdomain.pcapng
pcap-lite triage captures/beacon.pcapng -f html -o report.html
pcap-lite triage capture.pcapng --allow-domain os-vendor.example --allow-ip 192.0.2.5 --fail-on high
pcap-lite eval --runs 50 -f md
```

Every capture command takes `-f text|json|csv|md|html` where it makes sense, `-o FILE`, `--max-packets N`, and `--config thresholds.json` (any field of `pcap_lite.detect.Config`, unknown keys are rejected). `triage --fail-on SEVERITY` exits 1 when a finding at or above that level exists, for use in scripts. A missing or unrecognised file exits 2.

The dist name `pcap-lite` was free on PyPI when checked (the JSON API returned 404 on 2026-12-05), so no suffix is used. Nothing has been published.

## Detections

| ID | Severity | Fires when | Common false positives |
|---|---|---|---|
| DNS-LONG-LABEL | low | A query has a label of 50+ characters | CDNs, DKIM selectors, anti-spam lookups |
| DNS-HIGH-ENTROPY | medium | 8+ distinct subdomains of 16+ chars under one base domain, joined character entropy >= 3.5 bits and >= 0.95 of the maximum for the alphabet used | Hash-keyed CDN names, telemetry, reputation lookups |
| DNS-NXDOMAIN-RATE | medium | 10+ answers to one client and at least half are NXDOMAIN | Typos, broken search suffixes, captive-portal probes |
| DNS-TXT-BURST | low | 10+ TXT queries from one client inside 60 s | SPF/DKIM checks on mail servers, domain verification |
| BEACON | medium | 8+ connections from one host to one host/port/proto, median gap >= 5 s, robust CV (1.4826 x MAD / median) <= 0.15 and plain CV <= 0.5 | NTP, update checks, health probes. Ports 53 and 123 are allowlisted by default |
| PORT-SCAN | high | One source sent SYNs to 15+ ports on one target and <= 20% of handshakes completed | Authorized scanners, inventory tools |
| CLEARTEXT-PROTOCOL | medium, high if a login command was seen | FTP, Telnet, POP3 or IMAP on its standard port, confirmed by banner or commands. Credentials are never stored | Lab gear, anonymous FTP mirrors |
| TLS-SUSPICIOUS-TLD | medium | SNI ends in a watched TLD. The default list (`zip`, `mov`, `top`, `xyz`, `invalid`) is illustrative, not threat intel | Many legitimate sites use those TLDs |

Allowlists (`allow_domains`, `allow_ips`, `allow_ports`) move a finding to a "suppressed" list with the reason, instead of hiding it. Domains are matched against names the capture itself resolved to that IP (DNS answers and SNI).

## Evaluation / limits

`pcap-lite eval` builds every scenario with a seed, writes it in one of four container formats (rotating pcapng LE/BE, pcap micro/nano), parses it back, runs triage and compares findings to the planted ground truth.

- **Planted** (should fire): DNS tunnel (hex or base32 chunks in 56-char labels, sent as TXT), DGA-style NXDOMAIN storm, 60 s beacon with +/-3 s jitter, half-open SYN scan of about 150 ports, FTP login and Telnet prompt, TLS SNI under `.invalid`.
- **Hard negatives** (should stay quiet): NTP every 64 s and OS update checks every 300 s (allowlisted by port and by domain), 30 long but wordy CDN names, a busy HTTPS client with random timing and two typo NXDOMAINs, a mail server doing SPF TXT lookups spread over 30 minutes.
- **Known limits** (expected misses, reported separately and not counted as false negatives).
- Every scenario also carries background traffic: lookups then HTTPS to six servers at random intervals, a little IPv6, ARP, ping and a VLAN-tagged HTTP session.

Results for seeds 0 to 49 (`pcap-lite eval --runs 50 -f md`):

| Detection | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| DNS-LONG-LABEL | 50 | 0 | 0 | 1.00 | 1.00 |
| DNS-HIGH-ENTROPY | 50 | 0 | 0 | 1.00 | 1.00 |
| DNS-NXDOMAIN-RATE | 50 | 0 | 0 | 1.00 | 1.00 |
| DNS-TXT-BURST | 50 | 0 | 0 | 1.00 | 1.00 |
| BEACON | 50 | 1 | 0 | 0.98 | 1.00 |
| PORT-SCAN | 50 | 0 | 0 | 1.00 | 1.00 |
| CLEARTEXT-PROTOCOL | 100 | 0 | 0 | 1.00 | 1.00 |
| TLS-SUSPICIOUS-TLD | 50 | 0 | 0 | 1.00 | 1.00 |

| Known-limit scenario | Caught | Why it is missed |
|---|---:|---|
| limit_jittery_beacon | 0/50 | +/-50% jitter puts the robust CV far above 0.15 |
| limit_wordy_tunnel | 0/50 | Data encoded as dictionary words has normalized entropy near 0.94, under 0.95 |
| limit_slow_scan | 0/50 | 10 ports over 15 minutes is below the 15-port threshold |
| limit_ftp_alt_port | 0/50 | Cleartext checks only run on standard ports |
| limit_split_hello | 0/50 | No TCP reassembly, so a ClientHello split across segments loses its SNI |

How to read this honestly:

- **These numbers are close to perfect because I wrote both the generator and the thresholds.** The thresholds were tuned while looking at these same scenarios (the entropy cut moved from 0.90 to 0.95 to drop the wordy tunnel, the beacon rule gained a plain-CV cap and an 8-connection minimum after background traffic tripped it). That is circular. The table shows the detections behave as designed on the data they were designed for; it says nothing about real networks.
- **The one false positive is real and kept.** In seed 33, eight background HTTPS connections happened to have five of seven gaps near 270 s, which fooled the median-based CV. Small samples make robust statistics noisy; raising `beacon_min_connections` trades this for later detection.
- The entropy margin is thin: base32 and hex tunnels score 0.98 to 1.00, the wordy tunnel 0.94, CDN names 0.86 to 0.87. A tunnel with a slightly biased alphabet would slip under 0.95.
- Base domain is the last two labels; there is no public suffix list, so `a.b.example.co.uk`-style names group wrongly.
- DNS is parsed on UDP port 53 only. No DNS over TCP, DoH, DoT, mDNS.
- No IP reassembly, no TCP stream reassembly, no QUIC, no TLS beyond the first ClientHello record.
- Flows have no timeout: the same 5-tuple reused hours later is one flow.
- Everything is loaded into memory; there is no streaming mode for large files.
- Only link types Ethernet (1) and raw IP (101) are decoded; others are counted and skipped.
- Never run against a real capture, by design. Real traffic will need its own allowlists and thresholds.

## HTML report

`pcap-lite triage capture.pcapng -f html -o report.html` writes one file with no external links, fonts or scripts. It has an overview (tiles, findings, top talkers, protocol mix), a triage view (each finding with evidence, explanation, false-positive notes and an inline SVG timing chart for beacons), filterable flow and DNS tables, and a capture-details view with every parser issue. It follows the system light or dark setting, has a toggle (also `?theme=dark` in the URL), and turns off animation under `prefers-reduced-motion`. Capture-derived strings are escaped before they reach the page.

Example: [docs/example-report.html](docs/example-report.html) (from `pcap-lite demo`, seed 7).

| Dark | Triage |
|---|---|
| ![Overview, dark theme](docs/report-dark.png) | ![Triage view with beacon timing chart](docs/report-triage.png) |

Screenshots come from `python tools/screenshots.py`, which renders the report and drives headless Edge with `--force-prefers-reduced-motion`.

## Layout

```
src/pcap_lite/
  reader.py     pcap and pcapng readers, ParseIssue
  decode.py     link, network, transport, DNS and ClientHello decoders
  flows.py      bidirectional flow table, top talkers
  detect.py     detections, Config, allowlists
  analysis.py   reader + decoders + flows + detections
  generate.py   byte-level packet builders and pcap/pcapng writers
  scenarios.py  seeded planted, hard-negative and known-limit scenarios
  evaluate.py   precision/recall scoring
  report.py     text, JSON, CSV, Markdown, HTML
  cli.py        argparse entry point
tests/          pytest suite (formats, decoders, fuzzing, flows, detections, CLI, hygiene)
tools/          screenshot script
```

## Development

```
pip install -e ".[dev]"
ruff check .
pytest -q
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14. A hygiene test fails the build if any text file contains an em dash, or if anything under `src/` imports a networking or subprocess module.

## References

Formats and fields were checked against these documents:

- PCAP Capture File Format, draft-ietf-opsawg-pcap: https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcap
- PCAP Now Generic (pcapng) Capture File Format, draft-ietf-opsawg-pcapng: https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng
- RFC 1035, Domain Names, Implementation and Specification (message format, compression): https://www.rfc-editor.org/rfc/rfc1035
- RFC 8446, TLS 1.3 (record layer, ClientHello): https://www.rfc-editor.org/rfc/rfc8446
- RFC 6066, TLS Extensions (server_name): https://www.rfc-editor.org/rfc/rfc6066
- RFC 7301, TLS ALPN: https://www.rfc-editor.org/rfc/rfc7301

## Related projects

- [eml-trace](https://github.com/chasebuilds/eml-trace): offline email header and authentication forensics
- [dns-zone-lint](https://github.com/chasebuilds/dns-zone-lint): offline DNS zone and email-auth record linter
- [win-evtx-lite](https://github.com/chasebuilds/win-evtx-lite): Windows event log triage from exported XML/JSON

## License

MIT, copyright chasebuilds. See [LICENSE](LICENSE).
