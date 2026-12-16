# NetSentry

NetSentry is a C++17 network traffic analyser with a Wireshark-style desktop interface and a command-line engine. It captures live traffic (libpcap) or reads PCAP/PCAPNG files, decodes every packet into a protocol tree, follows TCP conversations with Wireshark-compatible sequence analysis, and runs built-in threat detection that links each finding to the packet that triggered it.

![NetSentry analysing a capture: packet list with TCP analysis colouring, plain-English insight, protocol tree, bytes, traffic pulse and threat radar](docs/images/netsentry-gui-dark.png)

Findings are investigation indicators, not proof of an attack. Capture only on networks you own or are authorised to monitor.

**New to NetSentry or to packet analysis?** Start with the [user guide](docs/USER_GUIDE.md). It covers your first five minutes with the practice capture, how to read a packet, a filter cheat sheet, step-by-step answers to common questions ("is anything suspicious?", "why is it slow?"), what each threat finding means, live capture, and troubleshooting.

## What it does

**Wireshark-style analysis**

- Three-pane layout: packet list, protocol details tree, and hex/ASCII bytes. Selecting a field highlights its bytes, and clicking a byte selects its field.
- Display filters in Wireshark syntax: `ip.addr == 10.0.0.0/8 && tcp.port in {80 443 8000..8080}`, `dns.qry.name contains "corp"`, `http.request.method matches "^(PUT|DELETE)$"`, `!(arp || icmp)`. The filter bar turns green, red or amber as you type, completes field names, and keeps history and saved filters. Amber warns about filters that are valid but probably wrong, such as `!tcp.flags.ack`.
- Coloring rules (threat packets, Bad TCP, checksum errors, malformed, RST, ICMP errors, ARP, SYN/FIN, HTTP, routing, broadcast) tuned for dark and light themes.
- TCP sequence analysis: relative sequence numbers, retransmission, fast and spurious retransmission, lost segment, ACKed unseen segment, out-of-order, duplicate ACK `#n`, zero window and probes, keep-alive, window update/full, reused ports, ACK RTT and initial RTT, and window scaling.
- Checksum validation for IPv4, TCP, UDP and ICMP, with offload detection so locally generated packets are reported as unverified rather than bad.
- Follow TCP/UDP stream with real reassembly: out-of-order data waits for the retransmission that fills the gap, and unrecoverable gaps are labelled.
- Statistics: capture properties, protocol hierarchy, conversations, endpoints, I/O graph, and Expert Info grouped by severity.
- Save, or export all, displayed or marked packets as PCAPNG/PCAP; export dissections as text, a JSON threat report, or a flow CSV.
- Wireshark keyboard shortcuts: Ctrl+E start/stop, Ctrl+K options, Ctrl+G go to packet, Ctrl+F find, Ctrl+M mark, Ctrl+. and Ctrl+, to move within a conversation, Ctrl+Alt+1…7 time formats.

**What NetSentry adds**

- **Threat radar:** a live list of findings (port scans, ARP spoofing, DNS tunnelling and NXDOMAIN bursts, SYN floods, reset storms, rogue DHCP, malformed traffic) with evidence, what to check next, and one-click filtering or jumping to the packet. F8 steps through threat packets.
- **Endpoint risk scores** (0–100) from the findings each host is responsible for, plus its TCP problems. ARP spoofing is charged to the host that claimed the address, not to the victim.
- **Plain-English insight** for every packet, for example "Fast retransmission: the sender re-sent this segment right after duplicate ACKs reported it missing…" or "192.168.1.20 requested printer.lan/admin/settings over unencrypted HTTP".
- **Traffic pulse:** a strip above the packet list showing packets per second for the whole capture, with amber ticks for TCP trouble and markers for threats. Click anywhere to jump to that moment.
- **Passive name learning** from DNS answers, TLS SNI, HTTP Host and DHCP hostnames, without making any DNS queries. Also TLS JA3/JA3S fingerprints, ALPN, and MAC vendors (from the system OUI list when present).
- Cleartext-credential detection: HTTP Basic credentials and any other Authorization header sent over plain HTTP are flagged as Expert Info security warnings.

**Made for first-time users**

- **Summary tab:** a plain-language report of the capture. It covers how long it lasted and how many devices took part, a health check (security, connection quality, data integrity), "Look at these first" (findings ranked by importance, each with what it means, what to do, and links that filter to the packets or jump to the first one), the busiest devices, the sites contacted, and what kinds of traffic they were. Open it with **Summary** in the toolbar or Ctrl+Shift+Y.
- **Quick views:** one-click buttons for common questions: Problems, Threats, Slow or lost data, Websites, Name lookups, New connections, Unencrypted logins, Device discovery, Selected host. Each button's tooltip shows the filter it applies, so people learn the syntax by using them.
- **Field explanations:** select any line in the packet details and a note below explains it in plain words, for example what TTL, a duplicate ACK or SNI means. About 170 fields and protocols are covered, and hovering shows the same text. Column headers have tooltips too.
- **Guided tour:** an 11-step spotlight walk-through of the window that runs the first time a capture opens. Arrow keys move through it and Esc leaves; run it again from Help › Getting Started Tour.
- **Practice capture:** built alongside the GUI (if Python 3 is available) and opened from the start page or Help › Open Practice Capture. It contains planted problems to find.
- **Terms explained:** a searchable glossary of about 30 networking terms (Help › Networking Terms Explained).
- Threat findings use friendly names ("Possible ARP spoofing" rather than `arp_ip_mac_change`), with a "What this means" paragraph.

![Light theme: HTTP request with cleartext credentials flagged in the details tree](docs/images/netsentry-gui-light.png)

## Build

Requirements: a C++17 compiler, CMake ≥ 3.16, libpcap development files (for live capture), and Qt 6 Widgets development files (for the GUI).

```sh
sudo apt-get install build-essential cmake libpcap-dev qt6-base-dev   # Debian/Ubuntu
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Build options:

| Option | Default | Effect |
|---|---|---|
| `NETSENTRY_BUILD_GUI` | `AUTO` | `AUTO` builds `netsentry-gui` when Qt 6 is found; `ON` requires it; `OFF` skips it |
| `NETSENTRY_ENABLE_LIVE` | `ON` if libpcap is found | Live capture and capture (BPF) filters |
| `NETSENTRY_STRICT_WARNINGS` | `OFF` | `-Werror` with extra warnings |
| `NETSENTRY_ENABLE_SANITIZERS` / `NETSENTRY_ENABLE_TSAN` | `OFF` | ASan+UBSan / ThreadSanitizer builds |
| `NETSENTRY_FETCH_GTEST` | `ON` | Fetch GoogleTest v1.15.2; set `FETCHCONTENT_SOURCE_DIR_GOOGLETEST` to build offline |

**No sudo?** If the Qt 6 runtime is installed (any desktop that runs Qt apps) but the development files aren't, `scripts/setup_qt_dev.sh` downloads the `-dev` packages with `apt-get download` and unpacks them into `.deps/qt6`, which CMake finds automatically. CMake itself can come from `pip install cmake`; this workspace keeps it in `.venv`, hence `.venv/bin/cmake` in the docs.

## Run

```sh
python3 samples/generate_demo.py              # writes samples/demo.pcapng (synthetic, nothing is sent)
build/gui/netsentry-gui samples/demo.pcapng
```

The demo capture is a small office network with a page load that suffers packet loss, HTTP Basic credentials sent to a printer, a TLS session with a stalled receiver, a port scan, ARP spoofing of the gateway, and DNS-tunnel-like lookups. Try the filter `tcp.analysis.flags || netsentry.alert`.

GUI command line:

```sh
netsentry-gui [file]                 # open a capture
netsentry-gui -i wlan0 -f "tcp port 443" -Y "tls.handshake.type == 1"   # capture now, with capture and display filters
netsentry-gui --theme light --select 42 file.pcapng
```

You can also drop a file onto the window or pick an interface on the start page, which shows live traffic sparklines per interface.

### Live capture permissions

Capturing needs `CAP_NET_RAW` and `CAP_NET_ADMIN`. Grant them to the binaries once, instead of running NetSentry as root:

```sh
scripts/enable_capture.sh            # uses sudo setcap; re-run after each rebuild
```

The GUI detects a missing permission and shows the exact command to run. Opening saved files never needs extra privileges.

### Command line

The `netsentry` CLI runs the same detection engine headless, which suits servers and batch jobs:

```sh
build/netsentry --file samples/demo.pcapng --verbose --report-json reports/summary.json --report-csv reports/flows.csv
build/netsentry --interface eth0 --filter 'tcp or udp' --duration 60 --stats-interval 5
```

Run `build/netsentry --help` for every option. Configuration is a strict JSON file ([config/netsentry.json](config/netsentry.json)) with detector thresholds, windows, flow limits and `disabled_rules`; the GUI uses the same file (Edit › Preferences).

## Architecture

```mermaid
flowchart LR
  A[libpcap interface / PCAP / PCAPNG] --> B[CaptureWorker thread]
  B --> C[CaptureSession]
  C --> D[Dissector: tree, fields, expert info]
  C --> E[TCP stream analysis]
  C --> F[Detection engine]
  D & E & F --> G[Packet store, lock-free reads]
  G --> H[Packet list model and parallel display filter]
  G --> I[Details tree, bytes, follow stream]
  G --> J[Threat radar, statistics, pulse]
```

The capture thread is the only writer: it stores each frame's bytes, dissects it, runs TCP analysis and detection, then publishes the frame with a release store. The GUI reads published frames without locks and re-dissects on demand for the details tree, so memory stays proportional to the capture size (about 600 bytes per packet beyond its bytes, measured on a 300,000-packet capture). Display filters run on all cores in the background. The CLI keeps its original bounded multi-threaded pipeline, which retains no payloads. More in the [user guide](docs/USER_GUIDE.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [protocol support](docs/PROTOCOL_SUPPORT.md), [detection rules](docs/DETECTION_RULES.md), [performance](docs/PERFORMANCE.md), and [security and privacy](docs/SECURITY.md).

## Privacy

The GUI keeps captured packets, including payloads, in memory so you can inspect and save them, as Wireshark does. Saved captures, text exports and reports can contain sensitive data such as credentials, names and internal addresses, so protect and expire them. The CLI does not retain payloads. NetSentry is passive: it never sends packets or makes DNS lookups.

## Status

The current verification evidence and remaining gaps are in [docs/CHECKLIST.md](docs/CHECKLIST.md).
