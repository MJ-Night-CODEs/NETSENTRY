# Security and privacy

## Input handling

Packet captures are untrusted input. The offline reader bounds PCAP records and PCAPNG blocks to 64 MiB, checks available bytes before decoding, and reports malformed records instead of intentionally retaining payload data. Protocol parsers validate their own header and payload boundaries. DNS compression traversal rejects forward/out-of-message pointers and applies a finite depth/step limit. DHCP option decoding validates each TLV and supports overload regions with bounds checks. The checked-in malformed-input tests cover truncated headers, invalid lengths, DNS pointer loops, invalid DHCP options, and zero-length messages. Fuzz harnesses exist, but no fuzz campaign has run because Clang/libFuzzer is unavailable here.

Checksum validation is not implemented. PCAPNG support covers common section, interface, enhanced-packet and simple-packet blocks; other block variants and unusual timestamp options may be unsupported. IPv6 extension traversal is finite. These limitations can affect results without implying malicious traffic.

## Memory and concurrency

The packet queue and reusable packet buffers have configured bounds. Flow state has a configured maximum and idle expiry, with oldest-last-seen eviction at capacity. Worker counters are local and merged after shutdown. Shared flow/detection maps use sharding. TSan and ASan/UBSan passed the current seven CTest entries; these tests are not proof of race freedom for all workload schedules.

LeakSanitizer could not run in the container: with `ASAN_OPTIONS=detect_leaks=1`, both NetSentry and a trivial empty program failed with the same ptrace-related fatal message. With leak detection disabled, ASan/UBSan passed. Valgrind is not installed, so leaks are not independently checked.

## Privacy notice

NetSentry does not store captured application payloads. During processing it retains or aggregates packet timestamps, sizes, source and destination addresses, ports, transport flags, protocol metadata, directional flow counts, DNS query names/response metadata, DHCP option values such as client/server/address data, ARP IP/MAC mappings, and finding evidence. These values may identify devices, users, internal services, or network behavior.

JSON exports include statistics, flow summaries, configuration/performance fields, and findings. CSV exports contain flow addresses, ports, counters, timestamps and flags. Files can therefore contain sensitive operational data even though payloads are not exported by default. Restrict filesystem permissions, use a retention policy, and review/redact reports before sharing. Do not capture networks without authorization.

## Operational limits

This build is offline-only. Live capture and BPF filtering are unavailable because libpcap development support is absent and the live source adapter is not implemented. Offline capture analysis needs no elevated privileges. A future live libpcap capture generally requires root or a narrowly assigned capture capability. Findings are heuristic investigation leads; they do not confirm attacks and must not be treated as automatic block decisions.
