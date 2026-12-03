# Architecture

## Packet path and ownership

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

Reading and analysis overlap instead of making capture reading wait for every packet's parsing. For offline files, the bounded queue makes producer backpressure explicit. For a future live source, the same backpressure would need a documented capture-drop policy and source statistics.

## Shutdown

SIGINT and SIGTERM handlers only store `true` into a lock-free atomic flag. The main loop observes it and stops reading, then closes the packet queue. Consumers continue draining already queued records. ThreadPool shutdown joins all workers, after which statistics/flows/findings are snapshotted and reports are flushed. The current policy is drain, not discard. Worker processing exceptions are counted and converted into a final processing error.

## Aggregation bounds

Flows use a directional five-tuple, expire on an idle maintenance interval, and are capped by configuration. At capacity the analyzer evicts the flow with the oldest observed `last_seen`; this is approximate under concurrent updates. Detector maps are sharded and use configured entry caps; some auxiliary state has bounded/capped cardinality without complete idle eviction. The implementation does not preserve application payloads or reconstruct full bidirectional TCP state.

## Evidence

The current strict Release CMake build and all nine CTest entries pass. ASan/UBSan (LeakSanitizer disabled due the environment failure) and TSan each pass the same nine tests. See `CHECKLIST.md` for commands, remaining gaps, and benchmark evidence.
