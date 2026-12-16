# Detection rules

The CLI and GUI share this engine. In the GUI every finding is linked to the frame that triggered it: the frame is coloured as a threat, a "NetSentry Threat Detection" node is added to its details tree, it is filterable with `netsentry.alert`, `netsentry.alert.rule == "..."` and `netsentry.alert.severity`, and it appears in the threat radar with its evidence and recommended checks. Endpoint risk (0–100) adds 35, 15 or 5 points per high, medium or low finding attributed to the host, plus up to 15 points for its share of TCP problems.

Every rule emits a structured heuristic finding with rule ID, severity, category, addresses/port when available, capture timestamp, confidence, evidence and recommended administrative checks. Findings do not confirm an attack. A configurable suppression interval is currently 60 seconds for repeated rule/source pairs.

| Rule ID | Trigger | False-positive notes |
|---|---|---|
| `malformed_packet` | Parser rejects header/payload bounds or an invalid protocol length | Capture truncation, offload artifacts, or unsupported variants can produce malformed indicators |
| `packet_size_anomaly` | Frame below 40 bytes or above 9000 bytes by default | Captures without Ethernet padding, jumbo frames, or different link types can be legitimate |
| `tcp_invalid_flag_combo` | SYN with FIN/RST, or FIN with RST | Middleboxes and malformed captures can alter flags |
| `tcp_port_sweep` | SYN without ACK to configured number of distinct ports (default 20) in a 10-second window | Approved inventory, monitoring and vulnerability-management jobs |
| `udp_port_sweep` | UDP packets to 30 distinct destination ports in a 10-second window. Replies from a service port (below 1024, or 1900/3478/5353/5355) to an ephemeral port (1024 and above) are not counted, so a busy DNS or NTP server answering many clients is not reported | Service discovery and monitoring; a scanner that deliberately uses source port 53 is not counted either |
| `horizontal_scan` | One source reaches 50 distinct destination addresses in a 10-second window | Inventory, backup or distributed application traffic |
| `tcp_syn_imbalance` | 100 inbound SYNs with fewer than one observed SYN-ACK per four SYNs in a 10-second window | Asymmetric capture, filtering, packet loss, or a busy/overloaded service |
| `tcp_reset_storm` | 100 reset packets from one host in a 10-second window | Application restarts, clients closing stale connections, or middlebox policy |
| `arp_ip_mac_change` | Sender IP maps to a different MAC within a 5-minute comparison interval. The finding's source is the claimed IP; the GUI's endpoint risk charges it to the host(s) owning the new MAC, i.e. the claimant, not the impersonated host | HA failover, VM migration, address reuse or legitimate NIC replacement |
| `dhcp_multiple_servers` | More than one DHCP server identifier observed in the capture | Multiple authorized servers, VLAN aggregation, or capture spanning scopes |
| `dhcp_conflicting_offer` | Same transaction/client key has a different offered IP or server | Retransmission, failover, or stale/reused transaction IDs |
| `dns_long_query` | Query name reaches 80 bytes | Long legitimate names and service discovery |
| `dns_query_rate` | 200 queries per source per 10-second window | Busy clients, resolvers or software update bursts |
| `dns_nxdomain_burst` | 20 NXDOMAIN responses per destination per 10-second window | Search suffix expansion, mistyped names or service discovery |
| `dns_large_response` | DNS message reaches 1232 bytes | DNSSEC, large legitimate records, EDNS and fragmented responses |
| `dns_tunnel_heuristic` | At least 20 unique names per source/window with a label of at least 24 bytes and estimated entropy >= 3.5 bits/character | Generated identifiers, CDN names, service discovery, telemetry and encoded but legitimate labels; inspect resolver logs and process context |

Defaults and thresholds can be set in `config/netsentry.json`; the parser rejects unknown keys, incorrect types, invalid ranges and unknown disabled rule names. DNS tunnel thresholds `dns_tunnel_unique_names` and `dns_tunnel_label_bytes` configure the unique-name count and label length. Entropy threshold is a fixed heuristic at 3.5 bits per character. Per-source state is windowed and bounded by tracking capacity. Some other auxiliary DNS/DHCP/suppression state is bounded or capped but does not have complete idle expiration. DHCP's multiple-server set is capture-wide. `tcp_syn_imbalance` is a simple endpoint heuristic; it does not correlate full bidirectional five-tuples. The self-test exercises positive and normal-traffic negative cases for implemented rules. Do not use these findings as automatic blocking decisions.
