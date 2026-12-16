# Performance

## Environment and method

Measurements ran on a 12th Gen Intel Core i5-1235U (10 cores/12 logical CPUs), 15,564,528 KiB RAM, Ubuntu Linux `7.0.0-44-generic`, GCC 15.2.0, CMake 4.5.1, and a strict-warning Release build (`-O3 -DNDEBUG`). Process affinity covered CPUs 0–11; cgroup `cpu.max` reported no quota. `perf stat` and `perf record` were blocked by `perf_event_paranoid=4`, so phase timing uses the included `netsentry_profile` utility. Each matrix row is five runs, and `/usr/bin/time -v` recorded peak RSS per run.

Command:

```sh
python3 benchmarks/run_matrix.py --binary /tmp/netsentry-cmake-build/netsentry \
  --repeats 5 --small 250000 --large 1000000 --sources 128 --csv benchmarks/results.csv
```

The generated PCAPs contain 250,000 records (17,500,269 bytes) and 1,000,000 records (70,000,269 bytes). Reported throughput is the application’s full offline analysis path. Elapsed and packet-rate values are median `[min,max]`; RSS is the maximum observed among the five runs.

| Records | Workers | Runs | Elapsed ms median [min,max] | Packets/s median [min,max] | Peak RSS KiB max |
|---:|---:|---:|---:|---:|---:|
| 250,000 | 1 | 5 | 483.285 [468.659,515.564] | 517,293 [484,905,533,436] | 25,424 |
| 250,000 | 2 | 5 | 285.544 [268.411,299.431] | 875,521 [834,916,931,407] | 25,256 |
| 250,000 | 4 | 5 | 244.883 [236.516,247.225] | 1,020,895 [1,011,224,1,057,010] | 25,388 |
| 250,000 | 8 | 5 | 244.672 [241.024,249.785] | 1,021,776 [1,000,860,1,037,241] | 25,876 |
| 1,000,000 | 1 | 5 | 1,886.816 [1,839.122,1,999.131] | 529,993 [500,217,543,737] | 25,380 |
| 1,000,000 | 2 | 5 | 1,094.469 [1,041.061,1,102.767] | 913,685 [906,809,960,558] | 25,444 |
| 1,000,000 | 4 | 5 | 888.893 [881.485,912.181] | 1,124,994 [1,096,273,1,134,449] | 25,500 |
| 1,000,000 | 8 | 5 | 908.099 [907.209,921.456] | 1,101,201 [1,085,239,1,102,281] | 25,628 |

The large-file one-worker spread was about 9%, while other configurations were tighter. Four workers reached 1.125 M packets/s on 1M records, 2.12x the one-worker median; eight workers were about 2.1% slower. On 250k records, four and eight workers were effectively tied (0.09% difference). This shows the measured crossover: increasing from four to eight workers did not improve throughput for these inputs. It does not establish a general performance guarantee.

## Where time goes

Manual phase timing on a separate 1,000,000-record, 67 MiB capture (`/tmp/netsentry-profile/test.pcap`) gave:

| Phase | Elapsed | Rate |
|---|---:|---:|
| Reader only | 39.459 ms | 25.34 M packets/s |
| Reader and stateless parser | 171.588 ms | 5.83 M packets/s |
| Reader and full synchronous analyzer | 1,653.040 ms | 605k packets/s |

The workload attributes about 132 ms to parsing beyond file reading and about 1,517 ms to analyzer maps, flow aggregation and detection. This is a manual instrumented path, not a hardware-counter profile. The original single analyzer mutex caused the earlier four-worker slowdown. Current work uses per-worker counters/findings, 64 flow/detection shards, batch queue transfer up to 64 records, and a bounded packet-vector reuse pool. Contention remains possible when workers process the same shard or hot source.

## Limits

Inputs are deterministic synthetic Ethernet/IPv4 captures, not representative production traces. Data has repeated scan-like traffic and 128 sources; results are sensitive to detector work, run-to-run system load and cache state. The benchmark reports process peak RSS but not allocator-level peak memory. Live capture and real-device throughput were not measured. Repeat on representative data and the deployment host before sizing a collector. Raw rows are in `benchmarks/results.csv`.

## GUI session engine

The GUI's `CaptureSession` does more per packet than the CLI pipeline: it stores the bytes, dissects every frame, runs TCP stream analysis, evaluates coloring rules and runs detection, all on the single capture thread. Measured on a 12th Gen Intel Core i5-1235U (12 threads) with a Release build (`-O2`), using a 300,000-packet synthetic PCAPNG from `samples/generate_samples.py --count 300000 --sources 200` (16.2 MB of packet bytes), three runs each:

| Measurement | Result |
|---|---:|
| Ingest (read + store + dissect + TCP analysis + coloring + detection) | 1,689–1,740 ms, 172k–178k packets/s |
| Display filter `tcp.flags.syn == 1 && tcp.flags.ack == 0` over all frames, one thread | 981–1,000 ms |
| Memory beyond the packet bytes (RSS growth minus captured bytes) | about 600 bytes per packet |
| GUI end to end: open file, apply filter, render, exit (offscreen) | 3.5 s wall clock, 261 MB peak RSS |

The GUI splits display filtering across all cores, so the single-thread figure is an upper bound per refilter. These packets are tiny SYN-only frames; captures with larger packets use more memory for bytes but similar per-packet overhead. As with the CLI figures, repeat on representative traffic before relying on these numbers.
