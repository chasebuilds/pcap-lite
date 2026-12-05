from pcap_lite.analysis import analyze_bytes
from pcap_lite.decode import TCP_ACK, TCP_SYN, decode_packet
from pcap_lite.flows import FlowTable, hostport, top_talkers
from pcap_lite.generate import Traffic, ethernet, ipv4, local_mac, tcp, write_pcapng
from pcap_lite.reader import Packet

C, S = "192.0.2.10", "198.51.100.20"


def analyze_traffic(tr: Traffic):
    return analyze_bytes(write_pcapng(tr.sorted_records()))


def test_bidirectional_aggregation():
    tr = Traffic(seed=3)
    end = tr.tcp_session(10.0, C, S, 443, [("c", b"a" * 100), ("s", b"b" * 300)], sport=40000)
    a = analyze_traffic(tr)
    assert len(a.flows) == 1
    f = a.flows[0]
    assert (f.client, f.cport, f.server, f.sport) == (C, 40000, S, 443)
    assert f.packets == 8 and f.packets_c2s == 5 and f.packets_s2c == 3
    assert f.bytes == f.bytes_c2s + f.bytes_s2c
    assert f.handshake and f.fin and not f.rst
    assert f.state == "closed"
    assert abs(f.duration - (end - 10.0)) < 1e-6
    assert f.c2s_samples == [b"a" * 100] and f.s2c_samples == [b"b" * 300]


def test_reset_and_syn_only_states():
    tr = Traffic(seed=4)
    tr.tcp_session(0, C, S, 443, [("c", b"x")], close="rst")
    tr.syn_probe(5, C, S, 81, open_port=False)
    tr.syn_probe(6, C, S, 22, open_port=True)
    a = analyze_traffic(tr)
    states = {f.sport: f.state for f in a.flows}
    assert states == {443: "reset", 81: "reset", 22: "reset"}
    half = next(f for f in a.flows if f.sport == 22)
    assert half.syn and half.synack and not half.handshake


def test_syn_only():
    tr = Traffic(seed=1)
    tr.frame(0, C, S, 6, tcp(C, S, 5555, 8080, 1, 0, TCP_SYN))
    f = analyze_traffic(tr).flows[0]
    assert f.state == "syn-only"


def test_initiator_from_synack_when_syn_missing():
    frame = ethernet(local_mac(C), local_mac(S), 0x0800, ipv4(S, C, 6, tcp(S, C, 443, 40000, 9, 2, TCP_SYN | TCP_ACK)))
    t = FlowTable()
    f = t.add(Packet(0, 0, len(frame), len(frame), frame, 1), decode_packet(frame))
    assert f.client == C and f.server == S and f.sport == 443


def test_udp_flow_and_dns_events():
    tr = Traffic(seed=2)
    tr.dns(1.0, C, "192.0.2.53", "news.example", answers=[(1, S)], sport=41000)
    a = analyze_traffic(tr)
    assert len(a.flows) == 1 and a.flows[0].proto == "UDP" and a.flows[0].state == "-"
    assert [e.response for e in a.dns] == [False, True]
    assert a.dns[1].answers == [S] and a.dns[1].client == C


def test_non_ip_counted():
    tr = Traffic(seed=2)
    tr.arp(0, C, "192.0.2.1")
    a = analyze_traffic(tr)
    assert a.flows == [] and a.stats["non_ip_packets"] == 1 and a.stats["protocols"] == {"ARP": 1}


def test_top_talkers_order():
    tr = Traffic(seed=5)
    tr.tcp_session(0, C, S, 443, [("s", b"z" * 5000)])
    tr.tcp_session(1, "192.0.2.11", S, 443, [("c", b"z" * 100)])
    a = analyze_traffic(tr)
    tops = top_talkers(a.flows, 3)
    assert tops[0]["ip"] == S
    assert {t["ip"] for t in tops} == {S, C, "192.0.2.11"}
    assert tops[0]["flows"] == 2


def test_sni_attached_to_flow():
    from pcap_lite.generate import client_hello

    tr = Traffic(seed=6)
    tr.tcp_session(0, C, S, 443, [("c", client_hello("docs.example", ["h2"]))])
    f = analyze_traffic(tr).flows[0]
    assert f.sni == "docs.example" and f.alpn == ["h2"]
    assert f.to_dict()["alpn"] == "h2"


def test_hostport_v6():
    assert hostport("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert hostport("192.0.2.1", 80) == "192.0.2.1:80"
    assert hostport("192.0.2.1", None) == "192.0.2.1"
