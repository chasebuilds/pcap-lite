"""pcap-lite: offline PCAP/PCAPNG parser and triage, standard library only."""

from .analysis import Analysis, analyze, analyze_bytes, analyze_file
from .decode import decode_packet
from .detect import Config, Finding
from .reader import Capture, Packet, ParseIssue, read_capture, read_file

__version__ = "0.1.0"

__all__ = [
    "Analysis", "Capture", "Config", "Finding", "Packet", "ParseIssue",
    "analyze", "analyze_bytes", "analyze_file", "decode_packet", "read_capture", "read_file", "__version__",
]
