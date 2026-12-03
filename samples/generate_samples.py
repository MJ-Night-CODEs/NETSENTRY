#!/usr/bin/env python3
"""Generate deterministic, synthetic Ethernet captures; performs no networking."""
import ipaddress
import argparse
import struct
from pathlib import Path


def frame(src_ip, dst_ip, sport, dport, timestamp, udp=False):
    src = ipaddress.IPv4Address(src_ip).packed
    dst = ipaddress.IPv4Address(dst_ip).packed
    if udp:
        dns = (struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) +
               b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1))
        transport = struct.pack("!HHHH", sport, dport, 8 + len(dns), 0) + dns
        proto = 17
    else:
        transport = struct.pack("!HHIIHHHH", sport, dport, timestamp, 0,
                                (5 << 12) | 2, 64240, 0, 0)
        proto = 6
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport),
                     timestamp & 0xffff, 0x4000, 64, proto, 0, src, dst)
    eth = bytes.fromhex("0200000000020200000000010800")
    return eth + ip + transport


def arp_request():
    eth = bytes.fromhex("ffffffffffff0200000000010806")
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    arp += bytes.fromhex("020000000001c0000201")
    arp += bytes(6) + bytes.fromhex("c0000202")
    return eth + arp


def dhcp_discover():
    bootp = bytearray(240)
    bootp[0:3] = bytes((1, 1, 6))
    bootp[4:8] = bytes.fromhex("12345678")
    bootp[28:34] = bytes.fromhex("020000000001")
    bootp[236:240] = bytes.fromhex("63825363")
    bootp.extend(bytes((53, 1, 1, 255)))
    udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bootp
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 7,
                     0, 64, 17, 0, bytes(4), bytes.fromhex("ffffffff"))
    return bytes.fromhex("ffffffffffff0200000000010800") + ip + udp


def ipv6_udp():
    src = ipaddress.IPv6Address("2001:db8::1").packed
    dst = ipaddress.IPv6Address("2001:db8::53").packed
    udp = struct.pack("!HHHH", 40000, 9999, 8, 0)
    header = struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, src, dst)
    return bytes.fromhex("02000000000202000000000186dd") + header + udp


def pcap(path, records):
    with path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, data in records:
            f.write(struct.pack("<IIII", ts, 0, len(data), len(data)))
            f.write(data)


def block(kind, body):
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def pcapng(path, records):
    with path.open("wb") as f:
        f.write(block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1)))
        f.write(block(1, struct.pack("<HHI", 1, 0, 65535)))
        for ts, packet in records:
            padded = packet + bytes((-len(packet)) % 4)
            ticks = ts * 1_000_000
            f.write(block(6, struct.pack("<IIIII", 0, ticks >> 32,
                                         ticks & 0xffffffff, len(packet), len(packet)) + padded))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=25,
                        help="packet count, including one UDP DNS-shaped packet")
    parser.add_argument("--sources", type=int, default=1,
                        help="number of synthetic source IPv4 addresses (1..200)")
    parser.add_argument("--output-dir", type=Path,
                        default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    if args.count < 5:
        parser.error("--count must be at least 5")
    if not 1 <= args.sources <= 200:
        parser.error("--sources must be between 1 and 200")
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True)
    records = [(1, frame(f"192.0.2.{10 + (i % args.sources)}", "198.51.100.8",
                         40000 + (i % 1000), 20 + (i % 24), i))
               for i in range(1, args.count - 3)]
    records += [(args.count - 3, frame("192.0.2.10", "198.51.100.53", 53000, 53, args.count - 3, True)),
                (args.count - 2, dhcp_discover()),
                (args.count - 1, arp_request()),
                (args.count, ipv6_udp())]
    pcap(out / "test.pcap", records)
    pcapng(out / "test.pcapng", records)
    print(f"Wrote {len(records)} synthetic packets to test.pcap and test.pcapng")


if __name__ == "__main__":
    main()
