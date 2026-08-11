"""Parse ESP32 offline benchmark serial output and plot on-device latency."""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path


PREFIX = "CSV,Hybrid-ASCON-ChaCha20,"
CSV_PATH = Path("evaluation/csv/esp32_ondevice_results.csv")
GRAPH_PATH = Path("evaluation/graphs/esp32_ondevice_latency.png")
FIELDS = ["payload_bytes", "avg_ms", "min_ms", "max_ms", "output_bytes", "success_rate"]


def parse_lines(lines: list[str]) -> list[dict[str, str]]:
    rows = []
    for line_number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line.startswith(PREFIX):
            continue
        parts = line.split(",")
        if len(parts) != 9 or parts[0:2] != ["CSV", "Hybrid-ASCON-ChaCha20"]:
            print(f"Skipping malformed CSV line {line_number}: {line}", file=sys.stderr)
            continue
        try:
            int(parts[2])
            float(parts[3]); float(parts[4]); float(parts[5]); int(parts[7]); float(parts[8])
        except ValueError:
            print(f"Skipping non-numeric CSV line {line_number}: {line}", file=sys.stderr)
            continue
        rows.append(dict(zip(FIELDS, [parts[2], parts[3], parts[4], parts[5], parts[7], parts[8]])))
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Convert ESP32 serial benchmark lines to evaluation CSV and a latency graph.")
    parser.add_argument("capture", nargs="?", default="esp32_serial.log", help="Serial capture path, or - for stdin (default: esp32_serial.log).")
    args = parser.parse_args()
    lines = sys.stdin.readlines() if args.capture == "-" else Path(args.capture).read_text(encoding="utf-8", errors="replace").splitlines()
    rows = parse_lines(lines)
    if not rows:
        print("FAIL: no valid ESP32 benchmark CSV lines found", file=sys.stderr)
        return 1

    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    with CSV_PATH.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    import matplotlib.pyplot as plt
    ordered = sorted(rows, key=lambda row: int(row["payload_bytes"]))
    plt.figure(figsize=(8, 5))
    plt.plot([int(r["payload_bytes"]) for r in ordered], [float(r["avg_ms"]) for r in ordered], marker="o")
    plt.xlabel("Payload size (bytes)")
    plt.ylabel("Average on-device encryption time (ms)")
    plt.title("ESP32 On-device Hybrid Crypto Latency")
    plt.grid(True, linestyle="--", alpha=0.5)
    plt.tight_layout()
    GRAPH_PATH.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(GRAPH_PATH, dpi=300)
    plt.close()
    print(f"Wrote {len(rows)} rows to {CSV_PATH}")
    print(f"Wrote {GRAPH_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
