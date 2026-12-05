"""Offline readers for classic pcap and pcapng files.

Both readers work on an in-memory ``bytes`` object, never raise on malformed
input, and report problems as :class:`ParseIssue` records with file offsets.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

PCAP_MAGIC_US = 0xA1B2C3D4
PCAP_MAGIC_NS = 0xA1B23C4D
PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_BOM = 0x1A2B3C4D
BT_IDB = 1
BT_SPB = 3
BT_EPB = 6
OPT_ENDOFOPT = 0
OPT_IF_NAME = 2
OPT_IF_TSRESOL = 9

# Anything larger than this per record is treated as corruption, not data.
MAX_RECORD = 1 << 18

_PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\x3c\x4d": (">", True),
    b"\x4d\x3c\xb2\xa1": ("<", True),
}
_SHB_BYTES = b"\x0a\x0d\x0d\x0a"


@dataclass(frozen=True)
class ParseIssue:
    offset: int
    code: str
    message: str

    def as_dict(self) -> dict:
        return {"offset": self.offset, "code": self.code, "message": self.message}


@dataclass
class Interface:
    linktype: int
    snaplen: int
    tsresol: int = 6
    name: str = ""
    section: int = 0

    @property
    def resolution(self) -> str:
        if self.tsresol & 0x80:
            return f"2^-{self.tsresol & 0x7F}"
        return {6: "us", 9: "ns", 3: "ms", 0: "s"}.get(self.tsresol, f"10^-{self.tsresol}")


@dataclass
class Packet:
    index: int
    ts_ns: int
    caplen: int
    origlen: int
    data: bytes
    linktype: int
    interface: int = 0
    offset: int = 0
    has_ts: bool = True

    @property
    def ts(self) -> float:
        return self.ts_ns / 1e9

    @property
    def truncated(self) -> bool:
        return self.caplen < self.origlen


@dataclass
class Capture:
    format: str = "unknown"
    byte_order: str = ""
    ts_precision: str = ""
    version: str = ""
    snaplen: int = 0
    file_size: int = 0
    sections: int = 0
    interfaces: list[Interface] = field(default_factory=list)
    packets: list[Packet] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    skipped_blocks: dict[int, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.format != "unknown"

    @property
    def linktypes(self) -> list[int]:
        return sorted({i.linktype for i in self.interfaces})

    def time_range(self) -> tuple[float, float] | None:
        stamped = [p.ts for p in self.packets if p.has_ts]
        return (min(stamped), max(stamped)) if stamped else None

    def summary(self) -> dict:
        rng = self.time_range()
        return {
            "format": self.format,
            "byte_order": self.byte_order,
            "ts_precision": self.ts_precision,
            "version": self.version,
            "snaplen": self.snaplen,
            "file_size": self.file_size,
            "sections": self.sections,
            "interfaces": [
                {"linktype": i.linktype, "snaplen": i.snaplen, "resolution": i.resolution, "name": i.name, "section": i.section}
                for i in self.interfaces
            ],
            "linktypes": self.linktypes,
            "packets": len(self.packets),
            "truncated_packets": sum(p.truncated for p in self.packets),
            "first_ts": rng[0] if rng else None,
            "last_ts": rng[1] if rng else None,
            "duration": (rng[1] - rng[0]) if rng else 0.0,
            "skipped_blocks": {f"0x{k:08x}": v for k, v in sorted(self.skipped_blocks.items())},
            "issues": [i.as_dict() for i in self.issues],
        }


def ticks_to_ns(ticks: int, tsresol: int) -> int:
    """Convert pcapng timestamp ticks to nanoseconds for an if_tsresol byte."""
    exp = tsresol & 0x7F
    if tsresol & 0x80:
        return (ticks * 1_000_000_000) >> exp
    if exp <= 9:
        return ticks * 10 ** (9 - exp)
    return ticks // 10 ** (exp - 9)


def read_file(path: str | Path, max_packets: int | None = None) -> Capture:
    return read_capture(Path(path).read_bytes(), max_packets=max_packets)


def read_capture(data: bytes, max_packets: int | None = None) -> Capture:
    data = bytes(data)
    cap = Capture(file_size=len(data))
    if len(data) < 4:
        cap.issues.append(ParseIssue(0, "too-short", f"file is {len(data)} bytes, no magic number"))
        return cap
    head = data[:4]
    if head in _PCAP_MAGICS:
        _parse_pcap(data, cap, max_packets)
    elif head == _SHB_BYTES:
        _parse_pcapng(data, cap, max_packets)
    else:
        cap.issues.append(ParseIssue(0, "bad-magic", f"unknown magic {head.hex()}"))
    return cap


def _full(max_packets: int | None, cap: Capture) -> bool:
    return max_packets is not None and len(cap.packets) >= max_packets


def _parse_pcap(data: bytes, cap: Capture, max_packets: int | None) -> None:
    e, nano = _PCAP_MAGICS[data[:4]]
    cap.format = "pcap"
    cap.byte_order = "little" if e == "<" else "big"
    cap.ts_precision = "ns" if nano else "us"
    n = len(data)
    if n < 24:
        cap.issues.append(ParseIssue(n, "truncated-header", "file header needs 24 bytes"))
        return
    major, minor, _r1, _r2, snaplen, lt_field = struct.unpack_from(e + "HHIIII", data, 4)
    cap.version = f"{major}.{minor}"
    cap.snaplen = snaplen
    linktype = lt_field & 0xFFFF
    cap.interfaces.append(Interface(linktype, snaplen, 9 if nano else 6))
    cap.sections = 1
    if major != 2:
        cap.issues.append(ParseIssue(4, "unusual-version", f"major version {major}, expected 2"))
    frac_limit = 1_000_000_000 if nano else 1_000_000
    off = 24
    while off < n and not _full(max_packets, cap):
        if n - off < 16:
            cap.issues.append(ParseIssue(off, "truncated-record-header", f"{n - off} bytes left, record header needs 16"))
            break
        sec, frac, incl, orig = struct.unpack_from(e + "IIII", data, off)
        if incl > MAX_RECORD:
            cap.issues.append(ParseIssue(off + 8, "caplen-implausible", f"captured length {incl} exceeds {MAX_RECORD}; stopping"))
            break
        if snaplen and incl > snaplen:
            cap.issues.append(ParseIssue(off + 8, "caplen-exceeds-snaplen", f"captured length {incl} > snaplen {snaplen}"))
        if frac >= frac_limit:
            cap.issues.append(ParseIssue(off + 4, "bad-timestamp-fraction", f"fraction {frac} >= {frac_limit}"))
        if orig < incl:
            cap.issues.append(ParseIssue(off + 12, "origlen-below-caplen", f"original length {orig} < captured {incl}"))
            orig = incl
        start = off + 16
        end = start + incl
        if end > n:
            cap.issues.append(ParseIssue(start, "truncated-record-data", f"record wants {incl} bytes, {n - start} left"))
            body = data[start:n]
            if body:
                cap.packets.append(_pkt(cap, sec, frac, nano, body, orig, linktype, off))
            break
        cap.packets.append(_pkt(cap, sec, frac, nano, data[start:end], orig, linktype, off))
        off = end


def _pkt(cap: Capture, sec: int, frac: int, nano: bool, body: bytes, orig: int, linktype: int, off: int) -> Packet:
    ts_ns = sec * 1_000_000_000 + (frac if nano else frac * 1000)
    return Packet(len(cap.packets), ts_ns, len(body), max(orig, len(body)), body, linktype, 0, off)


def _options(buf: bytes, e: str, start: int) -> tuple[list[tuple[int, bytes]], bool]:
    """Parse a pcapng option list. Returns (options, well_formed)."""
    opts: list[tuple[int, bytes]] = []
    off = start
    while off + 4 <= len(buf):
        code, ln = struct.unpack_from(e + "HH", buf, off)
        if code == OPT_ENDOFOPT:
            return opts, True
        if off + 4 + ln > len(buf):
            return opts, False
        opts.append((code, buf[off + 4 : off + 4 + ln]))
        off += 4 + ((ln + 3) & ~3)
    # A missing opt_endofopt is allowed; leftover bytes are not.
    return opts, off == len(buf)


def _parse_pcapng(data: bytes, cap: Capture, max_packets: int | None) -> None:
    cap.format = "pcapng"
    n = len(data)
    off = 0
    e: str | None = None
    ifaces: list[Interface] = []
    orders: list[str] = []
    while off < n and not _full(max_packets, cap):
        if n - off < 12:
            cap.issues.append(ParseIssue(off, "truncated-block-header", f"{n - off} bytes left, block needs 12"))
            break
        if data[off : off + 4] == _SHB_BYTES:
            if n - off < 28:
                cap.issues.append(ParseIssue(off, "truncated-shb", "section header block needs 28 bytes"))
                break
            bom = data[off + 8 : off + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                e = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                e = ">"
            else:
                cap.issues.append(ParseIssue(off + 8, "bad-byte-order-magic", f"byte-order magic {bom.hex()}"))
                break
            btype = PCAPNG_SHB
        else:
            # read_capture only routes here when the file starts with an SHB, so e is set.
            assert e is not None
            btype = struct.unpack_from(e + "I", data, off)[0]
        blen = struct.unpack_from(e + "I", data, off + 4)[0]
        if blen < 12 or blen % 4:
            cap.issues.append(ParseIssue(off + 4, "bad-block-length", f"block total length {blen} is not a multiple of 4 >= 12"))
            break
        if off + blen > n:
            cap.issues.append(ParseIssue(off, "truncated-block", f"block wants {blen} bytes, {n - off} left"))
            break
        trailer = struct.unpack_from(e + "I", data, off + blen - 4)[0]
        if trailer != blen:
            cap.issues.append(ParseIssue(off + blen - 4, "block-length-mismatch", f"trailing length {trailer} != {blen}"))
            break
        body = data[off + 8 : off + blen - 4]
        if btype == PCAPNG_SHB:
            if len(body) < 16:
                cap.issues.append(ParseIssue(off, "malformed-shb", "section header body too short"))
                break
            major, minor = struct.unpack_from(e + "HH", body, 4)
            if major != 1:
                cap.issues.append(ParseIssue(off + 12, "unsupported-version", f"pcapng major version {major}; stopping"))
                break
            cap.sections += 1
            ifaces = []
            orders.append("little" if e == "<" else "big")
            cap.version = cap.version or f"{major}.{minor}"
        elif btype == BT_IDB:
            if len(body) < 8:
                cap.issues.append(ParseIssue(off, "malformed-idb", "interface block body too short"))
            else:
                linktype, _res, snaplen = struct.unpack_from(e + "HHI", body, 0)
                iface = Interface(linktype, snaplen, 6, "", cap.sections - 1)
                opts, ok = _options(body, e, 8)
                if not ok:
                    cap.issues.append(ParseIssue(off + 16, "malformed-options", "interface options overrun the block"))
                for code, val in opts:
                    if code == OPT_IF_TSRESOL and len(val) >= 1:
                        iface.tsresol = val[0]
                    elif code == OPT_IF_NAME:
                        iface.name = val.decode("utf-8", "replace")
                ifaces.append(iface)
                cap.interfaces.append(iface)
        elif btype == BT_EPB:
            if len(body) < 20:
                cap.issues.append(ParseIssue(off, "malformed-epb", "enhanced packet block body too short"))
            else:
                if_id, hi, lo, caplen, origlen = struct.unpack_from(e + "IIIII", body, 0)
                room = len(body) - 20
                if caplen > room:
                    cap.issues.append(ParseIssue(off + 20, "epb-caplen-overflow", f"captured length {caplen} > {room} bytes in block; clamped"))
                    caplen = room
                if if_id >= len(ifaces):
                    cap.issues.append(ParseIssue(off + 8, "unknown-interface", f"interface id {if_id} not defined in this section"))
                else:
                    iface = ifaces[if_id]
                    pkt_data = body[20 : 20 + caplen]
                    ts_ns = ticks_to_ns((hi << 32) | lo, iface.tsresol)
                    cap.packets.append(
                        Packet(len(cap.packets), ts_ns, caplen, max(origlen, caplen), pkt_data, iface.linktype, cap.interfaces.index(iface), off)
                    )
        elif btype == BT_SPB:
            if len(body) < 4 or not ifaces:
                cap.issues.append(ParseIssue(off, "malformed-spb", "simple packet block without body or interface"))
            else:
                origlen = struct.unpack_from(e + "I", body, 0)[0]
                iface = ifaces[0]
                caplen = min(origlen, len(body) - 4)
                if iface.snaplen:
                    caplen = min(caplen, iface.snaplen)
                cap.packets.append(
                    Packet(len(cap.packets), 0, caplen, max(origlen, caplen), body[4 : 4 + caplen], iface.linktype, cap.interfaces.index(iface), off, False)
                )
        else:
            cap.skipped_blocks[btype] = cap.skipped_blocks.get(btype, 0) + 1
        off += blen
    uniq = sorted(set(orders))
    cap.byte_order = uniq[0] if len(uniq) == 1 else "mixed" if uniq else ""
    res = sorted({i.resolution for i in cap.interfaces})
    cap.ts_precision = ",".join(res)
    cap.snaplen = max((i.snaplen for i in cap.interfaces), default=0)
    if cap.sections == 0 and not cap.issues:
        cap.issues.append(ParseIssue(0, "no-sections", "no section header block found"))
