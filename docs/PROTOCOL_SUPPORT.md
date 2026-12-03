# Protocol support

| Layer | Current behavior |
|---|---|
| Ethernet II | Bounds-checked EtherType and header |
| VLAN | Up to four 802.1Q/QinQ tags |
| Linux cooked | SLL v1 and v2 headers |
| IPv4 | Version, IHL, total length, fragmentation and addresses; no checksum verification |
| IPv6 | Fixed header, payload bounds, common extension traversal, fragment handling |
| TCP | Ports, data offset, flags; no checksum verification |
| UDP | Ports and length validation; no checksum verification |
| ICMP/ICMPv6 | Header presence and protocol distribution only |
| ARP | Ethernet/IPv4 ARP fields, operation and sender/target addresses |
| DNS | UDP port 53, QR/rcode/ID, first question, query type, section counts, resource-record bounds |
| DHCP/BOOTP | UDP ports 67/68, BOOTP IDs/addresses/client MAC, common options, overloaded option regions |

DNS compression pointers reject forward/out-of-message pointers, loops, excessive depth and truncated labels; DNS message traversal is limited. DHCP TLVs validate option lengths and process file/sname overload areas. ARP checks variable address lengths and currently decodes Ethernet/IPv4 only. A malformed decoded payload is counted through the existing malformed-packet path. Payloads are not retained. DNS/DHCP metadata is parsed but not yet aggregated or exported as dedicated query/lease records. Non-initial IP fragments are not interpreted as transport traffic.

DNS analysis also has a configurable heuristic for a source producing many unique names with a long, high-entropy label in a time window. It is an investigation indicator for generated/encoded names; it does not classify a domain or confirm tunneling.
