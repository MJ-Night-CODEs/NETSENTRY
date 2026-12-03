# NetSentry continuation checklist and evidence

This checklist records observable implementation and commands. It does not treat compile-only work as complete.

## Step 1 — toolchain and dependencies

- [x] GCC 15.2.0 and CMake 4.5.1 (project `.venv`) verified; no interactive sudo used.
- [x] `pkg-config --modversion libpcap` unavailable; live capture and BPF are not implemented. Offline readers remain enabled.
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
- [ ] Live capture, capture-filter installation, periodic live summary, and `--stats-interval` are absent. `--interface` / `--filter` fail with diagnostics.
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

## Remaining specification gaps

No live packet source or BPF, no `--stats-interval`, no checksum verification, no detailed query/lease tables, no broad fuzz run, no full connection-state tracking, and no independently reviewed production security claim. The implemented analyzers are diagnostic heuristics for offline capture review.
