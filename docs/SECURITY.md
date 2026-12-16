# Security and privacy

## Input handling

Packet captures are untrusted input. The offline reader bounds PCAP records and PCAPNG blocks to 64 MiB, checks available bytes before decoding, and reports malformed records instead of intentionally retaining payload data. Protocol parsers validate their own header and payload boundaries. DNS compression traversal rejects forward/out-of-message pointers and applies a finite depth/step limit. DHCP option decoding validates each TLV and supports overload regions with bounds checks. The checked-in malformed-input tests cover truncated headers, invalid lengths, DNS pointer loops, invalid DHCP options, and zero-length messages. Fuzz harnesses exist, but no coverage-guided fuzz campaign has run because Clang/libFuzzer is unavailable here. As a substitute, the dissector, TCP analysis and follow-stream code were run under ASan/UBSan over about 362,000 randomly truncated and byte-mutated frames derived from the demo capture, with no sanitizer findings; this is far weaker than coverage-guided fuzzing.

The GUI dissector (`src/dissect.cpp`) reads every field through bounds-checked accessors; truncated or inconsistent headers become "malformed" expert errors rather than reads past the captured length, and DNS name decoding is bounded by a step limit and loop detection. IPv4, TCP, UDP and ICMP checksums are validated in the GUI. PCAPNG support covers common section, interface, enhanced-packet and simple-packet blocks; other block variants and unusual timestamp options may be unsupported. IPv6 extension traversal is finite. These limitations can affect results without implying malicious traffic.

## Memory and concurrency

The packet queue and reusable packet buffers have configured bounds. Flow state has a configured maximum and idle expiry, with oldest-last-seen eviction at capacity. Worker counters are local and merged after shutdown. Shared flow/detection maps use sharding. In the GUI session one capture thread writes and the GUI thread reads published frames without locks (atomic block pointers with release/acquire publication); statistics are guarded by a mutex. A dedicated test reads frames, filters and statistics while another thread appends; it and the rest of the suite pass under TSan and ASan/UBSan. Passing these tests is not proof of race freedom for every schedule.

LeakSanitizer could not run in the container: with `ASAN_OPTIONS=detect_leaks=1`, both NetSentry and a trivial empty program failed with the same ptrace-related fatal message. With leak detection disabled, ASan/UBSan passed. Valgrind is not installed, so leaks are not independently checked.

## Privacy notice

**The GUI keeps whole packets, including application payloads, in memory** for the lifetime of the open capture, so they can be inspected, followed and saved, as in Wireshark. Follow Stream shows payloads, and the details tree shows HTTP headers including Authorization values. Saved PCAP/PCAPNG files and text exports contain everything that was captured. The GUI performs no network activity of its own: names are learned passively from captured DNS/TLS/HTTP/DHCP, and MAC vendors come from a local file.

The CLI does not store captured application payloads. During processing it retains or aggregates packet timestamps, sizes, source and destination addresses, ports, transport flags, protocol metadata, directional flow counts, DNS query names/response metadata, DHCP option values such as client/server/address data, ARP IP/MAC mappings, and finding evidence. These values may identify devices, users, internal services, or network behavior.

JSON exports include statistics, flow summaries, configuration/performance fields, and findings. CSV exports contain flow addresses, ports, counters, timestamps and flags. Files can therefore contain sensitive operational data even though payloads are not exported by default. Restrict filesystem permissions, use a retention policy, and review/redact reports before sharing. Do not capture networks without authorization.

## Live capture and privileges

When built with libpcap, both front ends capture live traffic and accept BPF capture filters. Capturing needs `CAP_NET_RAW` and `CAP_NET_ADMIN`. Grant those two capabilities to the binaries with `scripts/enable_capture.sh` (`setcap cap_net_raw,cap_net_admin=eip`) rather than running the GUI as root, which would give a large GUI toolkit full privileges. Any user who can run a binary with these capabilities can sniff traffic on that host, so restrict who can execute it (for example with group ownership and mode 750). Reading capture files needs no privileges. Only capture on networks you own or are authorised to monitor.

## Operational limits

Findings are heuristic investigation leads; they do not confirm attacks and must not be treated as automatic block decisions.
