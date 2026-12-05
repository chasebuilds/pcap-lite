import random

from pcap_lite.decode import decode_packet, parse_client_hello
from pcap_lite.generate import TCP_ACK, TCP_PSH, client_hello, ethernet, ipv4, local_mac, tcp


def test_sni_and_alpn():
    ch = parse_client_hello(client_hello("login.shop.example", ["h2", "http/1.1"]))
    assert ch is not None
    assert ch.sni == "login.shop.example"
    assert ch.alpn == ["h2", "http/1.1"]
    assert ch.version == 0x0303
    assert ch.cipher_suites == 3
    assert 43 in ch.extensions and not ch.truncated


def test_no_sni_no_alpn():
    ch = parse_client_hello(client_hello(None))
    assert ch.sni is None and ch.alpn == [] and ch.extensions == [43]


def test_truncated_hello_flagged():
    raw = client_hello("cut.example", ["h2"])
    ch = parse_client_hello(raw[:60])
    assert ch is not None and ch.truncated and ch.sni is None


def test_not_a_client_hello():
    assert parse_client_hello(b"\x17\x03\x03\x00\x05hello") is None  # application data
    server_hello = bytearray(client_hello("x.example"))
    server_hello[5] = 2
    assert parse_client_hello(bytes(server_hello)) is None
    assert parse_client_hello(b"\x16\x03") is None
    assert parse_client_hello(b"GET / HTTP/1.1\r\n") is None


def test_garbage_extensions_do_not_raise():
    rng = random.Random(5)
    raw = bytearray(client_hello("fuzz.example", ["h2"]))
    for _ in range(300):
        b = bytearray(raw)
        for _ in range(4):
            b[rng.randrange(5, len(b))] = rng.randrange(256)
        parse_client_hello(bytes(b))


def test_client_hello_in_tcp_packet():
    a, s = "192.0.2.10", "203.0.113.77"
    seg = tcp(a, s, 40000, 443, 1, 1, TCP_ACK | TCP_PSH, client_hello("account-verify.invalid", ["h2"]))
    d = decode_packet(ethernet(local_mac(s), local_mac(a), 0x0800, ipv4(a, s, 6, seg)))
    assert d.tls.sni == "account-verify.invalid"
    assert "sni=account-verify.invalid" in d.summary()
