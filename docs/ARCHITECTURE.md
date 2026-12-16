# Architecture

NetSentry has two front ends over one engine: the `netsentry` CLI (a bounded multi-threaded pipeline that retains no payloads) and the `netsentry-gui` desktop application (an interactive session that keeps every frame for inspection). Both use the same capture readers, live-capture adapter and detection engine.

## CLI packet path and ownership

`CaptureReader` owns an input stream and incrementally reads classic PCAP or supported PCAPNG blocks. The main thread is the sole producer. It fills reusable packet vectors and moves owning `PacketRecord` objects into a bounded batch queue (up to 64 records per handoff). No worker outlives the owned record it parses, and packet payload bytes are cleared/recycled after analysis.

Each fixed ThreadPool job drains batches until the closed queue is empty. Parser functions are packet-local and return normalized metadata. Each worker has its own counters and findings; these are read/merged only after workers join. Flow and detection tables are shared behind fixed 64-shard mutex arrays. A flow tuple maps to one shard, so different tuples can update concurrently. Queue capacity applies backpressure to the producer and bounds queued packet storage.

```mermaid
flowchart LR
  A[PCAP / PCAPNG source] --> B[Capture producer and buffer pool]
  B --> C[Bounded batch queue]
  C --> D[ThreadPool workers]
  D --> E[Protocol parsers]
  E --> F[Sharded flow tracking]
  E --> G[Worker-local traffic statistics]
  E --> H[Detection rules]
  F --> I[Alert suppression and findings]
  G --> J[Terminal, JSON, and CSV reporters]
  H --> I
  I --> J
```

Reading and analysis overlap instead of making capture reading wait for every packet's parsing. For offline files, the bounded queue makes producer backpressure explicit. For live capture, libpcap's kernel buffer absorbs bursts; drops reported by libpcap are shown in the summary.

## Shutdown

SIGINT and SIGTERM handlers only store `true` into a lock-free atomic flag. The main loop observes it and stops reading, then closes the packet queue. Consumers continue draining already queued records. ThreadPool shutdown joins all workers, after which statistics/flows/findings are snapshotted and reports are flushed. The current policy is drain, not discard. Worker processing exceptions are counted and converted into a final processing error.

## Aggregation bounds

Flows use a directional five-tuple, expire on an idle maintenance interval, and are capped by configuration. At capacity the analyzer evicts the flow with the oldest observed `last_seen`; this is approximate under concurrent updates. Detector maps are sharded and use configured entry caps; some auxiliary state has bounded/capped cardinality without complete idle eviction. The CLI pipeline does not preserve application payloads; full TCP stream analysis lives in the GUI session described below.


## Interactive session (GUI)

`CaptureSession` (`include/netsentry/session.hpp`) is the GUI's engine. A `CaptureWorker` thread reads a file or a libpcap handle and is the session's only writer. For each frame, `CaptureSession::add`:

1. copies the bytes into 4 MiB arenas (no per-packet allocation);
2. runs the detection `Analyzer` and links any new finding to this frame;
3. dissects the frame (`dissect.cpp`) for its summary columns, then runs TCP stream analysis (relative sequence numbers, retransmission/loss/dup-ACK/window states, RTT) and UDP stream numbering;
4. applies the frame context (numbering, timing, analysis, threat) and evaluates the coloring rules, which are ordinary display filters;
5. updates statistics (conversations, endpoints, 1-second I/O buckets, protocol hierarchy, passive names) under a mutex;
6. publishes the frame with a release store of the frame count.

Frames live in fixed-size blocks reached through atomic block pointers, so the GUI thread can read any published frame without locking while capture continues. The details tree is not stored: the GUI re-dissects a single frame on selection (microseconds), keeping memory at roughly 600 bytes per packet beyond the packet bytes. Display filters compile to a small expression tree and are evaluated over all frames on every core in a background thread; results arrive through a queued signal tagged with a generation number, so a newer filter cancels an older one.

```mermaid
flowchart LR
  W[CaptureWorker thread] -->|add| S[CaptureSession]
  S --> A[(Frame blocks: bytes + summary + TCP analysis)]
  S --> T[(Stats under mutex: conversations, endpoints, I/O, alerts)]
  A -->|lock-free reads| M[PacketModel / filter workers]
  A -->|re-dissect one frame| D[Details tree + hex]
  T --> R[Threat radar, statistics windows, traffic pulse]
```

Follow Stream reassembles each direction in sequence order: data that arrives ahead of a hole waits until a retransmission fills it, retransmitted bytes appear once, and holes never filled are marked `[N bytes missing in capture]`.

The GUI is plain Qt Widgets (`gui/`): `main_window` (menus, toolbars, three panes, find bar, exports), `packet_model` (virtual table and background filtering), `hex_view`, `filter_edit` (validation, completion, saved filters), `pulse_widget`, `threat_panel` (findings and Expert Info), `io_graph`, `dialogs` (follow stream, conversations, endpoints, protocol hierarchy, properties, capture options, preferences, permission help), `welcome_page`, `theme` and `icons` (painted vector icons, no image assets).

## Evidence

See `CHECKLIST.md` for the build, test, sanitizer and benchmark evidence.
