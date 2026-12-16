# NetSentry continuation checklist and evidence

This checklist records observable implementation and commands. It does not treat compile-only work as complete.

## Step 1 — toolchain and dependencies

- [x] GCC 15.2.0 and CMake 4.5.1 (project `.venv`) verified; no interactive sudo used.
- [x] Originally `pkg-config --modversion libpcap` was unavailable. libpcap 1.10.6 development files are now present, so live capture and BPF filters are built by default (see Step 11).
- [x] GoogleTest v1.15.2 fetched through CMake FetchContent and built; fallback self-test remains available with `NETSENTRY_FETCH_GTEST=OFF`.
- [x] Strict CMake Release configure/build and CTest run successfully.

## Step 2 — throughput diagnosis and mitigation

- [x] `perf stat`/`perf record` unavailable because host `perf_event_paranoid=4`; phase timers used. 1M records: reader 42.814 ms, reader+parse 174.456 ms, reader+analyzer 1,691.270 ms.
- [x] Worker-local counters/findings, 64-shard flow/detection state, batched queue handoff (up to 64 records), and bounded packet-vector reuse pool implemented.
- [x] Five runs per 1/2/4/8-worker configuration at 250k and 1M records. Current matrix and peak RSS are recorded in `docs/PERFORMANCE.md` and `benchmarks/results.csv`.
- [x] Four workers beat one worker by 2.12x median on the 1M file. Four/eight worker results are effectively tied on the 250k file; eight workers were 2.1% slower on 1M. Five-run measurements and ranges are in `docs/PERFORMANCE.md`.

## Step 3 — LeakSanitizer

- [x] `ASAN_OPTIONS=detect_leaks=1` fails on NetSentry and a trivial empty C++ binary with the same ptrace-related LeakSanitizer fatal error.
- [x] ASan/UBSan passes with `ASAN_OPTIONS=detect_leaks=0`; Valgrind is not installed. Leak checking itself is unverified in this environment.

## Steps 4–7 — code and CLI

- [x] DNS decoder checks compression pointer direction, bounds and traversal depth; DHCP handles common options and overload; ARP handles Ethernet/IPv4. Valid and malicious inputs are exercised in `netsentry_selftest` and GoogleTest.
- [x] Heuristic findings cover malformed/size/flag anomalies, TCP and UDP port sweeps, horizontal scans, SYN imbalance, reset storms, DNS long/rate/NXDOMAIN/response size and long-label/unique-name tunneling indicators, DHCP server/offer conflicts, and ARP IP-to-MAC changes. `tests/selftest.cpp:test_detection` checks rule triggers plus non-triggering normal cases, including the DNS tunnel heuristic. Findings are indicators, not confirmed attacks.
- [x] JSON config validates keys, duplicates, types, values and disabled rule identifiers; scan thresholds are capped at 4096 to match detector state bounds.
- [x] Flow idle expiry, capacity cap and oldest-last-seen eviction are exercised in the self-test. Alert suppression, emitted/suppressed counters, and findings in JSON are exercised.
- [x] SIGINT/SIGTERM set a lock-free atomic flag only; main stops input, closes and drains the queue, joins workers, then reports. SIGTERM subprocess verification processed 12,332 of 1M records and exited 0 with valid JSON.
- [x] Terminal color output is TTY-gated; `--no-color` exists. CLI validates mode conflicts and numeric limits.
- [~] Live capture, BPF filters and `--stats-interval` are built with libpcap. Verified only as far as an unprivileged run on `lo`: `--interface lo --duration 1` exits 3 with "Attempt to create packet socket failed - CAP_NET_RAW may be required". A successful privileged capture has not been run in this environment. `--filter` with `--file` exits 2.
- [ ] Some auxiliary detector state is bounded/capped but does not have complete idle-time eviction. Configurable finding severity and a dedicated alert-export format are absent; JSON includes findings and suppression counts.

## Step 8 — tests and fuzzing

- [x] Nine CTest cases pass in strict Release: eight GoogleTest cases discovered by CTest plus `netsentry_selftest` (final command: `.venv/bin/ctest --test-dir build/verified --output-on-failure`, 9/9 passed).
- [x] ASan/UBSan with leak detection disabled: all 9 CTest cases pass in `/tmp/netsentry-asan-gt`.
- [x] TSan: all 9 CTest cases pass in `/tmp/netsentry-tsan-gt`; no reported races in these tests.
- [x] Four libFuzzer harnesses are checked in for Ethernet-to-transport parsing, DNS, DHCP and PCAP/PCAPNG reading.
- [ ] Fuzz harness build and 60-second campaigns were not run: this host has no `clang++` or `afl-fuzz`; CMake rejects the fuzzer option under GCC. Harness runtime/execution/crash counts are therefore unavailable.
- [ ] Full capture integration matrix (valid/malformed PCAPNG corpus, broad link types and worker shutdown cases) is not represented by separate GoogleTest fixtures; deterministic sample PCAP/PCAPNG processing has been run manually.

## Steps 9–10 — documentation and final verification

- [x] README, architecture, protocol support, detection, performance, security/privacy docs updated to match implementation and measured evidence.
- [x] Clean CMake configure/build ran in previously unused `build/verified` (pre-existing `build/netsentry` and `build/netsentry-selftest` were preserved); strict warnings enabled, all targets built.
- [x] `python3 samples/generate_samples.py --count 25 --sources 4 --output-dir /tmp/netsentry-samples`; PCAP analysis processed 25 packets / 1,595 bytes, 0 malformed, 24 flows. Python `json.tool` accepted the JSON and `csv.DictReader` read 24 flow rows.
- [x] Same generated PCAPNG analyzed quietly with two workers and returned exit 0.
- [x] CLI manual exit checks: `--help` 0, conflicting `--file`/`--interface` 2, missing file 3, `--threads 0` 2, unsupported `--filter` 2.
- [x] SIGTERM previously verified on the 1M-packet capture: signal-driven stop returned 0 with a valid report after processing 12,332 packets. Queue drain/join behavior is also covered by the self-test.
- [x] `CaptureInput.ReadsClassicPCAPAndPCAPNGAndRejectsTruncatedRecord` constructs valid PCAP and PCAPNG fixtures and rejects a truncated record; it passes in Release, ASan/UBSan and TSan suites.
- [x] DNS tunneling heuristic has positive and normal-traffic negative tests; label-length and unique-name thresholds are configurable. The five-run benchmark matrix was refreshed after adding this detector.

## Step 11 — desktop GUI and session engine (branch `feature/wireshark-style-gui`)

- [x] Qt 6.10.2 Widgets GUI (`netsentry-gui`) builds with zero warnings under `-Wall -Wextra`; the engine builds with `NETSENTRY_STRICT_WARNINGS=ON`. Without sudo, `scripts/setup_qt_dev.sh` reproduced the Qt development kit from scratch in an empty directory, and a clean configure and build of the GUI against it succeeded.
- [x] New engine modules: `dissect` (protocol tree, 198 filter fields plus aliases, expert info, checksums with offload detection, JA3/JA3S), `filter` (Wireshark-syntax display filters), `session` (frame store, TCP analysis, coloring, conversations/endpoints/I-O/hierarchy, follow stream, risk scores) and `capture` additions (interface list, BPF validation, PCAP/PCAPNG writers).
- [x] `ctest --test-dir build/dev`: 32/32 pass (31 GoogleTest cases plus the self-test). New cases cover MD5, dissection of TCP/DNS/TLS/HTTP/ARP, malformed and truncated input, filter syntax/semantics/completion, TCP sequence analysis (relative numbers, RTT, iRTT, window scaling, lost segment, dup ACK numbering, fast/normal retransmission), keep-alive vs duplicate ACK, follow-stream reassembly and gap labelling, conversation direction, threat-to-frame linking and coloring, ARP-spoof risk attribution, UDP service replies vs sweeps, session reports, PCAPNG round trip, BPF validation, and concurrent reads during capture.
- [x] ThreadSanitizer build: 31/31 GoogleTest cases pass with no reports, including the concurrent reader/writer test. ASan/UBSan build (leak detection disabled as before): 31/31 pass.
- [x] Sanitized mutation run: dissector, full trees, TCP analysis and follow-stream over 3 × 120,800 truncated/byte-flipped frames from the demo capture (seeds 1–3), plus all frames of the sample PCAP/PCAPNG; no ASan/UBSan findings. This is not coverage-guided fuzzing.
- [x] Bugs found and fixed in existing code while building the GUI: DNS compression pointers were treated as frame offsets instead of message offsets, so every real DNS response with a compressed name was counted as malformed (demo capture: 14 → 0 malformed); `udp_port_sweep` counted a resolver's replies to ephemeral client ports as a scan. Each fix has a regression test.
- [x] `python3 samples/generate_demo.py`: 604-packet synthetic office capture. CLI reports 0 malformed and exactly the four planted findings (`tcp_port_sweep`, `arp_ip_mac_change`, `dns_tunnel_heuristic`, `dns_nxdomain_burst`). In the GUI, `tcp.analysis.flags || netsentry.alert` displays exactly the planted events: previous segment not captured, two dup ACKs, fast retransmission, zero window, keep-alive, keep-alive ACK, window update, scan, ARP spoof and DNS lookups.
- [x] GUI verified with offscreen screenshots (`QT_QPA_PLATFORM=offscreen`, hidden `--screenshot`) of the start page, packet view in dark and light themes, a display filter (valid, invalid and warning states), the empty-filter state, Follow TCP Stream, Conversations, Endpoints, Protocol Hierarchy, I/O Graph, Expert Info, Capture Properties and the capture-permission dialog. Interactive input (mouse/keyboard) was not exercised by automated tests.
- [x] 300,000-packet capture: ingest at 172k–178k packets/s, about 600 bytes of memory per packet beyond packet bytes; GUI open + filter + render in 3.5 s (see `docs/PERFORMANCE.md`).
- [x] CLI regression checks re-run: `--help` 0, conflicting `--file`/`--interface` 2, missing file 3, `--threads 0` 2, `--filter` with a file 2; JSON report parses and the flow CSV has 181 rows for the demo capture.

## Remaining specification gaps

- A successful privileged live capture has not been run here (no capture capability in this environment). The GUI's live path, including drop counting, auto-scroll and stop conditions, is therefore unverified beyond the permission-failure path.
- No coverage-guided fuzzing (Clang/libFuzzer unavailable). The dissector has had only the sanitized mutation run above.
- The GUI has no automated interaction tests; behaviour was checked through screenshots and the engine tests.
- TCP reassembly is used for Follow Stream only. HTTP/TLS messages spanning several segments are decoded from the first segment, not reassembled.
- Some auxiliary detector state is bounded but lacks idle-time eviction; no detailed DNS query or DHCP lease tables; no independently reviewed production security claim. Findings remain heuristic investigation leads.
