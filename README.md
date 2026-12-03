# NetSentry

NetSentry is a passive C++17 command-line analyzer for classic PCAP and common PCAPNG captures. It streams packets through a bounded producer-consumer pipeline, extracts protocol metadata, maintains bounded traffic and flow summaries, evaluates heuristic findings, and can export JSON and CSV reports.

This is a verified offline analysis foundation, not a production-ready IDS. Live capture, BPF filtering, continuously refreshed live summaries, and several complete production acceptance items are not implemented. See [the checklist](docs/CHECKLIST.md) for evidence and remaining work.

## Features

- Offline classic PCAP and common PCAPNG input without loading the full capture into memory.
- Ethernet II, up to four VLAN tags, Linux cooked v1/v2, IPv4, IPv6 extension headers, TCP, UDP, ICMP metadata, DNS, DHCP/BOOTP and Ethernet/IPv4 ARP parsing.
- Bounded packet queue and packet-buffer recycling, batched handoff, configurable worker count, worker-local counters, and sharded flow/detection maps.
- Directional five-tuple flows with idle expiry and oldest-last-seen eviction.
- Heuristic indicators for malformed and unusual-size packets, TCP flag combinations, TCP/UDP port sweeps, horizontal scans, TCP SYN imbalance/reset activity, DNS query patterns, DHCP server conflicts, and ARP address mapping changes.
- Structured findings, same-rule/source suppression, JSON reports, flow CSV reports, terminal summaries, and deterministic sample generation.
- Strict configuration-key/type/range validation and disable-able rule IDs.

Findings are investigation indicators, not confirmed attacks. Captures are untrusted input. Parsing avoids retaining application payloads.

## Build and tests

Requirements are a C++17 compiler and CMake. GoogleTest is fetched at pinned tag v1.15.2 when absent and network access is available; `NETSENTRY_FETCH_GTEST=OFF` leaves the standalone self-test as a fallback.

On Ubuntu, install `build-essential cmake`. For the current CMake project:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DNETSENTRY_STRICT_WARNINGS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

This workspace installed CMake 4.5.1 in `.venv` without sudo, so commands here use `.venv/bin/cmake`. A clean verified build is recorded in the final checklist. AddressSanitizer/UndefinedBehaviorSanitizer and ThreadSanitizer are separate configurations:

```sh
cmake -S . -B build-asan -DNETSENTRY_ENABLE_SANITIZERS=ON -DNETSENTRY_FETCH_GTEST=OFF
cmake --build build-asan --parallel
ASAN_OPTIONS=detect_leaks=0 ctest --test-dir build-asan --output-on-failure
cmake -S . -B build-tsan -DNETSENTRY_ENABLE_TSAN=ON -DNETSENTRY_FETCH_GTEST=OFF
cmake --build build-tsan --parallel
ctest --test-dir build-tsan --output-on-failure
```

LeakSanitizer is unavailable in this container: it fails identically on NetSentry and a trivial empty program with a ptrace-related fatal message. Valgrind is not installed. See [security notes](docs/SECURITY.md).

## Usage

Generate deterministic sample captures:

```sh
python3 samples/generate_samples.py
```

Analyze offline PCAP or PCAPNG:

```sh
build/netsentry --file samples/test.pcap --threads 4 --config config/netsentry.json \
  --report-json reports/summary.json --report-csv reports/flows.csv --verbose --no-color
build/netsentry --file samples/test.pcapng --threads 1
```

The implemented CLI options are `--file`, `--interface` (diagnostic only; live capture is unavailable), `--threads`, `--queue-size`, `--filter` (rejected because capture filtering is unavailable), `--config`, `--duration`, `--report-json`, `--report-csv`, `--verbose`, `--quiet`, `--no-color`, `--help`, and `--version`. Exactly one of `--file` or `--interface` is required. Worker count is limited to 1–256, queue size to 1–1,000,000, and duration to 0–86,400 seconds.

Configuration is a JSON object. Unknown or duplicate keys, malformed JSON, wrong value types, invalid rule IDs and out-of-range values are rejected. Supported values include flow capacity/idle timeout, detector thresholds and windows, ARP comparison time, alert suppression, and `disabled_rules`. See [config/netsentry.json](config/netsentry.json).

## Live capture and permissions

Live capture and BPF are not built because libpcap development files were unavailable in the inspected environment. `NETSENTRY_ENABLE_LIVE=ON` checks for libpcap but does not provide a live adapter. A future libpcap-based build will typically need root or a narrowly scoped capture capability; offline files do not require elevated permissions. No active probing or packet injection is implemented.

## Architecture

The capture producer streams records into a bounded queue in batches. Workers drain batches, parse packet-local immutable bytes, update per-worker statistics, and update sharded shared flow and detector state. Queue backpressure bounds memory; closing it wakes consumers, which drain queued packets before worker shutdown. On SIGINT/SIGTERM, the handler only sets a lock-free atomic flag. Normal control flow stops reading, closes the queue, drains pending work, joins workers and writes reports.

```mermaid
flowchart LR
  A[PCAP / PCAPNG source] --> B[Capture producer]
  B --> C[Bounded batch queue]
  C --> D[ThreadPool workers]
  D --> E[Protocol parsers]
  E --> F[Sharded flow tracking]
  E --> G[Worker-local statistics]
  E --> H[Detection rules]
  F --> I[Reporters]
  G --> I
  H --> J[Suppression and findings]
  J --> I
```

More details: [architecture](docs/ARCHITECTURE.md), [protocol support](docs/PROTOCOL_SUPPORT.md), [detection rules](docs/DETECTION_RULES.md), [performance](docs/PERFORMANCE.md), [security and privacy](docs/SECURITY.md).

## Privacy and limitations

Packet payloads are not retained. The program aggregates addresses, ports, protocol metadata, packet sizes, timestamps, flow flags/counters, DNS names and DHCP/ARP metadata for analysis; JSON findings and flow CSV exports may contain sensitive network information. Protect reports and limit their retention.

Known gaps include live capture/BPF, checksum verification, a continuously updating live display, the `--stats-interval` option, detailed exported DNS/DHCP records, full flow connection-state inference, and fuzz execution. DNS tunneling heuristics are available but are not a verdict. The configured flow and detector capacities bound major tracking maps, but some auxiliary detector sets use bounded/capped state without complete idle expiry. See the checklist for the exact verified state.

## Performance

Current benchmark results, full environment details, raw five-run measurements, and an observed worker crossover are in [docs/PERFORMANCE.md](docs/PERFORMANCE.md). Four workers were fastest on the 1M-record capture; four and eight workers were effectively tied on 250k records. These measurements are host-specific and include full analyzer work.
