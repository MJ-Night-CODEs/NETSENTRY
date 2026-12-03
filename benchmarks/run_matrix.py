#!/usr/bin/env python3
"""Run a repeatable PCAP/thread-count matrix and print wall time, RSS and rates."""
import argparse
import csv
import re
import statistics
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("build/netsentry"))
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--small", type=int, default=250_000)
    parser.add_argument("--large", type=int, default=1_000_000)
    parser.add_argument("--sources", type=int, default=128)
    parser.add_argument("--csv", type=Path, default=Path("benchmarks/results.csv"))
    args = parser.parse_args()
    binary = args.binary.resolve()
    repo = Path(__file__).resolve().parents[1]
    generator = repo / "samples/generate_samples.py"
    args.csv.parent.mkdir(parents=True, exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory(prefix="netsentry-bench-") as temp:
        temp_path = Path(temp)
        captures = {}
        for label, count in (("small", args.small), ("large", args.large)):
            out = temp_path / label
            subprocess.run(["python3", str(generator), "--count", str(count),
                            "--sources", str(args.sources), "--output-dir", str(out)],
                           check=True, stdout=subprocess.DEVNULL)
            capture = out / "test.pcap"
            captures[label] = capture
        for label, capture in captures.items():
            size = capture.stat().st_size
            for threads in (1, 2, 4, 8):
                for run in range(1, args.repeats + 1):
                    timing = temp_path / f"time-{label}-{threads}-{run}.txt"
                    command = ["/usr/bin/time", "-v", "-o", str(timing), str(binary),
                               "--file", str(capture), "--threads", str(threads)]
                    completed = subprocess.run(command, check=True, text=True,
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    match = re.search(r"Elapsed: ([0-9.]+) ms  Throughput: ([0-9]+) packets/s, ([0-9.]+) MiB/s", completed.stdout)
                    rss = re.search(r"Maximum resident set size \(kbytes\): (\d+)", timing.read_text())
                    if not match or not rss:
                        raise RuntimeError("could not parse application or /usr/bin/time output")
                    results.append({"size": label, "capture_bytes": size, "threads": threads,
                                    "run": run, "elapsed_ms": float(match.group(1)),
                                    "packets_per_second": int(match.group(2)),
                                    "mib_per_second": float(match.group(3)),
                                    "peak_rss_kib": int(rss.group(1))})
    with args.csv.open("w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    print("size,threads,runs,elapsed_ms_median[min,max],pkt/s_median[min,max],peak_RSS_KiB_max")
    for label in ("small", "large"):
        for threads in (1, 2, 4, 8):
            group = [r for r in results if r["size"] == label and r["threads"] == threads]
            elapsed = [r["elapsed_ms"] for r in group]
            rates = [r["packets_per_second"] for r in group]
            rss = max(r["peak_rss_kib"] for r in group)
            print(f"{label},{threads},{len(group)},{statistics.median(elapsed):.3f} [{min(elapsed):.3f},{max(elapsed):.3f}],"
                  f"{int(statistics.median(rates))} [{min(rates)},{max(rates)}],{rss}")
    print(f"raw measurements: {args.csv}")


if __name__ == "__main__":
    main()
