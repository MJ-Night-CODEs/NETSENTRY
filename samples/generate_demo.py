#!/usr/bin/env python3
"""Write a deterministic, synthetic "small office" capture for exploring NetSentry.

The capture contains ordinary traffic (ARP, DNS, HTTP, TLS with SNI, NTP, mDNS,
SSDP, ICMP) plus a few problems and attacks for the analyser to find:
packet loss with retransmissions and duplicate ACKs, a zero window, HTTP Basic
credentials in clear text, a TCP port scan, ARP spoofing of the gateway and a
DNS-tunnel-like burst of NXDOMAIN lookups.

Everything is generated locally; no packets are sent. All addresses are from
private or documentation ranges.

    python3 samples/generate_demo.py               # writes samples/demo.pcapng
    python3 samples/generate_demo.py -o out.pcapng
"""
import argparse
import base64
import ipaddress
import random
import struct
from pathlib import Path

GW_MAC = bytes.fromhex("e8de27a1b2c3")
ATTACKER_MAC = bytes.fromhex("02c0ffee0066")
LAPTOP_MAC = bytes.fromhex("3c22fb112233")
PRINTER_MAC = bytes.fromhex("0026ab445566")
TV_MAC = bytes.fromhex("a4779a778899")
BROADCAST = b"\xff" * 6

LAPTOP = "192.168.1.20"
PRINTER = "192.168.1.30"
TV = "192.168.1.41"
ATTACKER = "192.168.1.66"
GATEWAY = "192.168.1.1"
DNS = "192.168.1.1"
WEB = "203.0.113.10"       # documentation range
TLS_SERVER = "198.51.100.7"
INTRANET = "192.168.1.5"
INTRANET_MAC = bytes.fromhex("525400abcdef")

packets = []  # (timestamp seconds, frame bytes)


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ip4(a):
    return ipaddress.IPv4Address(a).packed


def eth(dst, src, ethertype, payload):
    return dst + src + struct.pack("!H", ethertype) + payload


ip_id = [0x1000]


def ipv4(src, dst, proto, payload, ttl=64):
    ip_id[0] = (ip_id[0] + 1) & 0xFFFF
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ip_id[0], 0x4000, ttl, proto, 0, ip4(src), ip4(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def l4_checksum(src, dst, proto, segment):
    pseudo = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, len(segment))
    return csum(pseudo + segment)


def udp(src, sport, dst, dport, payload):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = l4_checksum(src, dst, 17, seg) or 0xFFFF
    return ipv4(src, dst, 17, seg[:6] + struct.pack("!H", c) + seg[8:])


def tcp(src, sport, dst, dport, seq, ack, flags, payload=b"", window=64240, options=b""):
    while len(options) % 4:
        options += b"\x01"
    off = (20 + len(options)) // 4
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off << 4, flags, window, 0, 0) + options + payload
    c = l4_checksum(src, dst, 6, seg)
    return ipv4(src, dst, 6, seg[:16] + struct.pack("!H", c) + seg[18:])


def emit(ts, frame):
    packets.append((ts, frame))


FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class Tcp:
    """A TCP connection with sequence bookkeeping; returns frames via emit()."""

    def __init__(self, cip, cmac, cport, sip, smac, sport, cisn, sisn, rtt=0.03, wscale=7):
        self.c = (cip, cmac, cport)
        self.s = (sip, smac, sport)
        self.cseq, self.sseq = cisn, sisn
        self.rtt = rtt
        self.wscale = wscale

    def _send(self, ts, from_client, flags, payload=b"", seq=None, window=None, options=b""):
        a, b = (self.c, self.s) if from_client else (self.s, self.c)
        my = self.cseq if from_client else self.sseq
        peer = self.sseq if from_client else self.cseq
        if seq is None:
            seq = my
        win = window if window is not None else (502 if from_client else 1024)
        frame = tcp(a[0], a[2], b[0], b[2], seq, peer if flags & ACK else 0, flags, payload, win, options)
        emit(ts, eth(b[1], a[1], 0x0800, frame))
        return seq

    def handshake(self, ts):
        opts_c = struct.pack("!BBH", 2, 4, 1460) + b"\x04\x02" + struct.pack("!BBII", 8, 10, 1000, 0) + b"\x01" + struct.pack("!BBB", 3, 3, self.wscale)
        opts_s = struct.pack("!BBH", 2, 4, 1400) + b"\x04\x02" + struct.pack("!BBII", 8, 10, 5000, 1000) + b"\x01" + struct.pack("!BBB", 3, 3, 7)
        self._send(ts, True, SYN, window=64240, options=opts_c)
        self.cseq += 1
        self._send(ts + self.rtt, False, SYN | ACK, window=65160, options=opts_s)
        self.sseq += 1
        self._send(ts + self.rtt + 0.0004, True, ACK)
        return ts + self.rtt + 0.0004

    def data(self, ts, from_client, payload, flags=PSH | ACK, window=None):
        self._send(ts, from_client, flags, payload, window=window)
        if from_client:
            self.cseq += len(payload)
        else:
            self.sseq += len(payload)

    def ack(self, ts, from_client, window=None):
        self._send(ts, from_client, ACK, window=window)

    def close(self, ts):
        self._send(ts, True, FIN | ACK)
        self.cseq += 1
        self._send(ts + self.rtt, False, FIN | ACK)
        self.sseq += 1
        self._send(ts + self.rtt + 0.0003, True, ACK)


def dns_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def dns_query(ts, client, cmac, sport, qid, name, qtype=1):
    payload = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)
    emit(ts, eth(GW_MAC, cmac, 0x0800, udp(client, sport, DNS, 53, payload)))


def dns_answer(ts, client, cmac, sport, qid, name, addrs, rcode=0, cname=None, qtype=1):
    answers = b""
    count = 0
    target_ptr = b"\xc0\x0c"
    if cname:
        cdata = dns_name(cname)
        answers += target_ptr + struct.pack("!HHIH", 5, 1, 300, len(cdata)) + cdata
        count += 1
        target_ptr = struct.pack("!H", 0xC000 | (12 + len(dns_name(name)) + 4 + 12))
    for a in addrs:
        answers += target_ptr + struct.pack("!HHIH", 1, 1, 120, 4) + ip4(a)
        count += 1
    payload = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, count, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1) + answers
    emit(ts, eth(cmac, GW_MAC, 0x0800, udp(DNS, 53, client, sport, payload)))


def arp(ts, op, smac, sip, tmac, tip, dst=None):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, smac, ip4(sip), tmac, ip4(tip))
    emit(ts, eth(dst or (BROADCAST if op == 1 else tmac), smac, 0x0806, body + bytes(18)))


def client_hello(sni):
    rnd = bytes(range(32))
    ciphers = struct.pack("!7H", 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030)
    host = sni.encode()
    ext = b""
    ext += struct.pack("!HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host               # server_name
    ext += struct.pack("!HHH", 10, 8, 6) + struct.pack("!3H", 29, 23, 24)                           # supported_groups
    ext += struct.pack("!HHB", 11, 2, 1) + b"\x00"                                                 # ec_point_formats
    alpn = b"\x02h2\x08http/1.1"
    ext += struct.pack("!HHH", 16, len(alpn) + 2, len(alpn)) + alpn                               # ALPN
    ext += struct.pack("!HHB", 43, 5, 4) + struct.pack("!2H", 0x0304, 0x0303)                       # supported_versions
    body = struct.pack("!H", 0x0303) + rnd + b"\x20" + bytes(range(32)) + struct.pack("!H", len(ciphers)) + ciphers + b"\x01\x00"
    body += struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def server_hello():
    ext = struct.pack("!HHH", 43, 2, 0x0304) + struct.pack("!HHH", 51, 36, 29) + struct.pack("!H", 32) + bytes(32)
    body = struct.pack("!H", 0x0303) + bytes(range(32, 64)) + b"\x20" + bytes(range(32)) + struct.pack("!H", 0x1301) + b"\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs + b"\x14\x03\x03\x00\x01\x01"


def app_data(n, seed):
    r = random.Random(seed)
    return b"\x17\x03\x03" + struct.pack("!H", n) + bytes(r.getrandbits(8) for _ in range(n))


def build():
    rng = random.Random(20261216)
    t = 0.0

    # --- Network chatter: ARP for the gateway, DHCP-less static setup, mDNS, SSDP
    arp(t, 1, LAPTOP_MAC, LAPTOP, bytes(6), GATEWAY)
    arp(t + 0.0011, 2, GW_MAC, GATEWAY, LAPTOP_MAC, LAPTOP)
    mdns = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + dns_name("_ipp._tcp.local") + struct.pack("!HH", 12, 1)
    emit(t + 0.05, eth(bytes.fromhex("01005e0000fb"), LAPTOP_MAC, 0x0800, udp(LAPTOP, 5353, "224.0.0.251", 5353, mdns)))
    ssdp = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n")
    emit(t + 0.21, eth(bytes.fromhex("01005e7ffffa"), TV_MAC, 0x0800, udp(TV, 50123, "239.255.255.250", 1900, ssdp)))

    # --- NTP sync
    ntp = bytes([0x23]) + bytes(47)
    emit(t + 0.4, eth(GW_MAC, LAPTOP_MAC, 0x0800, udp(LAPTOP, 123, "192.0.2.123", 123, ntp)))
    emit(t + 0.43, eth(LAPTOP_MAC, GW_MAC, 0x0800, udp("192.0.2.123", 123, LAPTOP, 123, bytes([0x24, 2, 0, 0xE9]) + bytes(44))))

    # --- DNS + HTTP page load with packet loss, dup ACKs and fast retransmission
    t = 1.0
    dns_query(t, LAPTOP, LAPTOP_MAC, 51001, 0x1A2B, "intranet.example.org")
    dns_answer(t + 0.012, LAPTOP, LAPTOP_MAC, 51001, 0x1A2B, "intranet.example.org", [WEB], cname="www.example.org")
    c = Tcp(LAPTOP, GW_MAC, 50311, WEB, GW_MAC, 80, 0x3A1F0001, 0x9C000001, rtt=0.024)
    c.c = (LAPTOP, LAPTOP_MAC, 50311)  # client frames come from the laptop MAC
    t = c.handshake(t + 0.02)
    req = (b"GET /reports/q4.html HTTP/1.1\r\nHost: intranet.example.org\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n"
           b"Accept: text/html\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\n\r\n")
    c.data(t + 0.001, True, req)
    body = b"<html><head><title>Q4 report</title></head><body>" + b"x" * 5400 + b"</body></html>"
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nServer: nginx\r\n\r\n" % len(body)
    resp = head + body
    mss = 1388
    segs = [resp[i:i + mss] for i in range(0, len(resp), mss)]
    ts = t + 0.03
    seq0 = c.sseq
    offsets = []
    off = 0
    for s in segs:
        offsets.append(off)
        off += len(s)
    # segment 2 is lost on the wire; client sends duplicate ACKs; server fast-retransmits
    for i, s in enumerate(segs):
        if i == 1:
            continue
        c._send(ts, False, ACK | (PSH if i == len(segs) - 1 else 0), s, seq=seq0 + offsets[i])
        ts += 0.0008
        if i == 0:
            c.sseq = seq0 + offsets[1]
            c.ack(ts, True)
        elif i >= 2:
            c.ack(ts + 0.0002, True)  # dup ACKs for the hole
        ts += 0.0004
    c._send(ts + 0.004, False, ACK, segs[1], seq=seq0 + offsets[1])  # fast retransmission
    c.sseq = seq0 + len(resp)
    c.ack(ts + 0.0045, True)
    t = ts + 0.5
    c.close(t)

    # --- HTTP Basic credentials in clear text to the printer's admin page
    t = 3.0
    p = Tcp(LAPTOP, LAPTOP_MAC, 50340, PRINTER, PRINTER_MAC, 80, 0x11111111, 0x22222222, rtt=0.002)
    t = p.handshake(t)
    cred = base64.b64encode(b"admin:Spring2026!").decode()
    p.data(t + 0.001, True, ("POST /admin/settings HTTP/1.1\r\nHost: printer.lan\r\nAuthorization: Basic %s\r\n"
                             "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 18\r\n\r\nsnmp_community=pub" % cred).encode())
    p.data(t + 0.006, False, b"HTTP/1.1 302 Found\r\nLocation: /admin/\r\nContent-Length: 0\r\n\r\n")
    p.ack(t + 0.0065, True)
    p.close(t + 0.2)

    # --- TLS 1.3 session with SNI + a slow receiver (window full, zero window, keep-alive, window update)
    t = 5.0
    dns_query(t, LAPTOP, LAPTOP_MAC, 51002, 0x2B3C, "files.example.net")
    dns_answer(t + 0.018, LAPTOP, LAPTOP_MAC, 51002, 0x2B3C, "files.example.net", [TLS_SERVER])
    s = Tcp(LAPTOP, LAPTOP_MAC, 50402, TLS_SERVER, GW_MAC, 443, 0x51A00000, 0x7E000000, rtt=0.041, wscale=0)
    t = s.handshake(t + 0.03)
    s.data(t + 0.001, True, client_hello("files.example.net"))
    s.data(t + 0.045, False, server_hello() + app_data(980, 1))
    s.ack(t + 0.046, True)
    s.data(t + 0.050, True, app_data(64, 2))
    ts = t + 0.1
    for k in range(4):
        s.data(ts, False, app_data(1200, 10 + k), flags=ACK)
        ts += 0.002
    s.ack(ts, True, window=0)                     # receiver stalls: zero window
    s._send(ts + 0.25, False, ACK, b"", seq=s.sseq - 1)   # keep-alive / window probe
    s.ack(ts + 0.2505, True, window=0)
    s.ack(ts + 0.9, True, window=8192)            # window update
    s.data(ts + 0.95, False, app_data(1200, 20), flags=PSH | ACK)
    s.ack(ts + 0.952, True, window=8192)
    s.close(ts + 2.0)

    # --- Background web browsing (adds volume to the graphs)
    t = 8.0
    for n in range(12):
        sport = 50500 + n
        name = ["news", "mail", "cdn", "api", "chat", "docs"][n % 6] + ".example.com"
        server = "198.51.100.%d" % (20 + n % 6)
        dns_query(t, LAPTOP, LAPTOP_MAC, 52000 + n, 0x3000 + n, name)
        dns_answer(t + 0.01 + rng.random() * 0.01, LAPTOP, LAPTOP_MAC, 52000 + n, 0x3000 + n, name, [server])
        b = Tcp(LAPTOP, LAPTOP_MAC, sport, server, GW_MAC, 443, rng.getrandbits(32), rng.getrandbits(32), rtt=0.02 + rng.random() * 0.05)
        tt = b.handshake(t + 0.03)
        b.data(tt + 0.001, True, client_hello(name))
        b.data(tt + b.rtt, False, server_hello() + app_data(600, n))
        for k in range(rng.randint(3, 9)):
            tt += b.rtt + 0.05 + rng.random() * 0.4  # next request only after the previous reply
            b.data(tt, True, app_data(rng.randint(80, 400), 100 + k))
            b.data(tt + b.rtt, False, app_data(rng.randint(400, 1300), 200 + k))
            b.ack(tt + b.rtt + 0.0005, True)
        b.close(tt + 0.6)
        t += 1.4 + rng.random()

    # --- ICMP: ping to the gateway, an unreachable port
    t = 12.5
    for k in range(3):
        echo = struct.pack("!BBHHH", 8, 0, 0, 0x4E53, k + 1) + bytes(range(48))
        echo = echo[:2] + struct.pack("!H", csum(echo)) + echo[4:]
        emit(t + k, eth(GW_MAC, LAPTOP_MAC, 0x0800, ipv4(LAPTOP, GATEWAY, 1, echo)))
        reply = b"\x00" + echo[1:2] + b"\0\0" + echo[4:]
        reply = reply[:2] + struct.pack("!H", csum(reply)) + reply[4:]
        emit(t + k + 0.0009, eth(LAPTOP_MAC, GW_MAC, 0x0800, ipv4(GATEWAY, LAPTOP, 1, reply)))
    probe = udp(LAPTOP, 40404, INTRANET, 9999, b"hello?")
    emit(t + 3.2, eth(INTRANET_MAC, LAPTOP_MAC, 0x0800, probe))
    unreach = struct.pack("!BBHI", 3, 3, 0, 0) + probe[:28]
    unreach = unreach[:2] + struct.pack("!H", csum(unreach)) + unreach[4:]
    emit(t + 3.2007, eth(LAPTOP_MAC, INTRANET_MAC, 0x0800, ipv4(INTRANET, LAPTOP, 1, unreach)))

    # --- Port scan of the laptop from an unknown host on the LAN
    t = 20.0
    arp(t - 0.5, 1, ATTACKER_MAC, ATTACKER, bytes(6), LAPTOP)
    arp(t - 0.4995, 2, LAPTOP_MAC, LAPTOP, ATTACKER_MAC, ATTACKER)
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 9100, 5432, 6379, 27017]
    for k, port in enumerate(ports):
        ts = t + k * 0.013
        emit(ts, eth(LAPTOP_MAC, ATTACKER_MAC, 0x0800, tcp(ATTACKER, 61000, LAPTOP, port, 0xDEAD0000 + k, 0, SYN, window=1024, options=struct.pack("!BBH", 2, 4, 1460))))
        if port == 22:
            emit(ts + 0.0003, eth(ATTACKER_MAC, LAPTOP_MAC, 0x0800, tcp(LAPTOP, 22, ATTACKER, 61000, 0x0BADF00D, 0xDEAD0000 + k + 1, SYN | ACK, window=64240)))
            emit(ts + 0.0006, eth(LAPTOP_MAC, ATTACKER_MAC, 0x0800, tcp(ATTACKER, 61000, LAPTOP, 22, 0xDEAD0000 + k + 1, 0, RST, window=0)))
        else:
            emit(ts + 0.0002, eth(ATTACKER_MAC, LAPTOP_MAC, 0x0800, tcp(LAPTOP, port, ATTACKER, 61000, 0, 0xDEAD0000 + k + 1, RST | ACK, window=0)))

    # --- ARP spoofing: the attacker claims to be the gateway
    t = 26.0
    for k in range(4):
        arp(t + k * 1.0, 2, ATTACKER_MAC, GATEWAY, LAPTOP_MAC, LAPTOP)

    # --- DNS tunnelling-like burst of long, random NXDOMAIN lookups
    t = 32.0
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    for k in range(28):
        label = "".join(rng.choice(alphabet) for _ in range(40))
        name = "%s.%d.exfil.example" % (label, k)
        qid = 0x5000 + k
        dns_query(t + k * 0.12, LAPTOP, LAPTOP_MAC, 53000 + k, qid, name, qtype=16)
        dns_answer(t + k * 0.12 + 0.02, LAPTOP, LAPTOP_MAC, 53000 + k, qid, name, [], rcode=3, qtype=16)

    # --- Normal traffic resumes
    t = 37.0
    for n in range(6):
        b = Tcp(LAPTOP, LAPTOP_MAC, 50600 + n, "198.51.100.%d" % (20 + n), GW_MAC, 443, rng.getrandbits(32), rng.getrandbits(32), rtt=0.03)
        tt = b.handshake(t)
        b.data(tt + 0.001, True, client_hello(["news", "mail", "cdn", "api", "chat", "docs"][n] + ".example.com"))
        b.data(tt + 0.03, False, server_hello() + app_data(500, n))
        for k in range(5):
            tt += 0.2
            b.data(tt, False, app_data(1300, 300 + k), flags=ACK)
            b.ack(tt + 0.0004, True)
        b.close(tt + 0.3)
        t += 1.1

    packets.sort(key=lambda p: p[0])
    return packets


def block(kind, body):
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def option(code, value):
    return struct.pack("<HH", code, len(value)) + value + bytes((-len(value)) % 4)


def write_pcapng(path, records, base_ts):
    with path.open("wb") as f:
        shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + option(4, b"NetSentry demo generator") + option(0, b"")
        f.write(block(0x0A0D0D0A, shb))
        idb = struct.pack("<HHI", 1, 0, 262144) + option(2, b"eth0") + option(9, b"\x06") + option(0, b"")
        f.write(block(1, idb))
        for ts, data in records:
            ticks = base_ts * 1_000_000 + int(round(ts * 1_000_000))
            padded = data + bytes((-len(data)) % 4)
            f.write(block(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + padded))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", "--output", default=str(Path(__file__).with_name("demo.pcapng")))
    args = parser.parse_args()
    records = build()
    write_pcapng(Path(args.output), records, base_ts=1_797_400_000)  # 2026-12-16
    print("wrote %d packets to %s" % (len(records), args.output))


if __name__ == "__main__":
    main()
