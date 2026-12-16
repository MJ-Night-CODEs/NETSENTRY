# Protocol support

NetSentry has two decoders. The **dissector** (`src/dissect.cpp`) powers the GUI: it builds the full protocol tree, filterable fields and expert information. The **metadata parsers** (`src/parsers.cpp`, `src/core.cpp`) feed the detection engine and the CLI, and extract only what detection needs.

## Link layers (dissector)

| Link type | Notes |
|---|---|
| Ethernet II (1) | MAC vendor names from `/usr/share/ieee-data/oui.txt` when present; locally administered/multicast bits |
| 802.1Q / QinQ VLAN | Stacked tags |
| Linux cooked capture v1 (113) and v2 (276) | Used by the `any` interface |
| BSD loopback/null (0, 108) | Address family from either byte order |
| Raw IP (12, 14, 101, 228, 229) | IPv4 or IPv6 by version nibble |

## Network and transport (dissector)

| Protocol | Decoded | Analysis |
|---|---|---|
| ARP | Ethernet/IPv4 requests, replies, gratuitous ARP | Plain-English "who has / is at"; spoofing detection in the engine |
| IPv4 | All header fields, flags, options length, fragments | Header checksum validated |
| IPv6 | Fixed header and hop-by-hop, routing, fragment, destination options, AH | Bounded extension traversal |
| ICMP | Echo, unreachable (with codes), redirect, time exceeded, embedded original header | Checksum validated; errors are expert notes/warnings |
| ICMPv6 | Echo, errors, neighbour/router discovery | Checksum validated |
| IGMP | Membership queries and reports | |
| TCP | Ports, flags, window, all common options (MSS, window scale, SACK, timestamps) | Checksum validated; full stream analysis in the session (below) |
| UDP | Ports, length | Checksum validated; UDP stream numbering |

**Checksum offload.** On captures taken on the sending host, NICs fill in checksums after the capture point. When a stored TCP/UDP checksum is zero, or equals the folded pseudo-header sum, NetSentry reports it as *unverified* (as Wireshark does with offload enabled) rather than *bad*. Snaplen-truncated packets are also unverified, not malformed.

## TCP stream analysis (session)

Per stream and direction: relative sequence/ACK numbers, next sequence number, calculated window with window scaling, ACK RTT to the acknowledged frame, initial RTT from the handshake. Flags follow Wireshark's definitions: retransmission, fast retransmission, spurious retransmission, out-of-order, previous segment not captured, ACKed unseen segment, duplicate ACK `#n` of frame *x*, zero window, zero-window probe, keep-alive, keep-alive ACK, window update, window full, reused ports. All are filterable as `tcp.analysis.*` fields; `tcp.analysis.flags` matches any problem.

## Applications (dissector)

| Protocol | Detection | Decoded |
|---|---|---|
| DNS, mDNS, LLMNR | UDP/TCP 53, 5353, 5355 | Header, flags, rcode, questions and all answer/authority/additional records; record data decoded for A, AAAA, CNAME, NS, PTR, MX, TXT and OPT (type names for the rest); compression with loop protection; answers feed passive name learning |
| DHCP / BOOTP | UDP 67/68 | Message type, addresses, client MAC, hostname, requested address, server identifier, lease time, parameter list |
| TLS | TCP, any port by record-header check; port 443 continuation data | Record types and versions; ClientHello SNI, ALPN, supported versions, cipher suites, **JA3**; ServerHello negotiated version and **JA3S**; TLS 1.3 sessions are labelled TLSv1.3 |
| HTTP/1.x | TCP, request/response line heuristics | Method, URI, host, status, headers, content type; **Authorization headers over plain HTTP are flagged** |
| SSDP | UDP 1900 | Request line and headers |
| SSH | `SSH-` banner on any port; TCP 22 | Protocol and software version from the banner; later packets shown as encrypted |
| QUIC | UDP 443 long headers | Version, packet type, connection IDs |
| NTP | UDP 123 | Leap indicator, version, mode, stratum, transmit timestamp |

Everything else is shown as `Data` with its length.

## Detection metadata (engine)

The engine's parsers cover Ethernet II, up to four VLAN tags, Linux cooked v1/v2, IPv4, IPv6 extension headers, TCP, UDP, ICMP metadata, DNS (first question, rcode, section counts, resource-record bounds), DHCP/BOOTP options including overloaded `file`/`sname` areas, and Ethernet/IPv4 ARP. DNS compression pointers are offsets from the start of the DNS message; pointers that jump forward, leave the message, or loop are rejected, and traversal depth is limited. Non-initial IP fragments are not interpreted as transport traffic.

## Display filter fields

Help › Display Filter Reference (F1) lists every field with its type and description, searchable. Wireshark names are used where they exist (`ip.addr`, `tcp.stream`, `dns.qry.name`, `tls.handshake.extensions_server_name`, `http.host`, `frame.time_relative`, `_ws.expert`, `_ws.malformed`…), plus aliases such as `ssl`, `bootp`, `ip.host` and `tls.sni`. NetSentry adds `netsentry.alert`, `netsentry.alert.rule` and `netsentry.alert.severity`, and `tls.handshake.ja3` / `ja3s`.
