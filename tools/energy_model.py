from __future__ import annotations

import argparse
import csv
from pathlib import Path

def estimate_energy_joules(payload_bytes: int, overhead_bytes: int, *, cycles_per_byte: float, cpu_j_per_cycle: float, radio_j_per_byte: float) -> float:
    # Simple analytic model:
    # - CPU energy: cycles_per_byte * total_bytes * cpu_j_per_cycle
    # - Radio energy: total_tx_bytes * radio_j_per_byte
    total_bytes = payload_bytes + overhead_bytes
    cpu_energy = cycles_per_byte * total_bytes * cpu_j_per_cycle
    radio_energy = total_bytes * radio_j_per_byte
    return cpu_energy + radio_energy

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="evaluation")
    ap.add_argument("--overhead", type=int, default=92, help="Measured fixed overhead (bytes) from evaluation.")
    # Default parameters are illustrative; adjust to match a target MCU/radio datasheet.
    ap.add_argument("--cycles_per_byte", type=float, default=35.0)
    ap.add_argument("--cpu_j_per_cycle", type=float, default=1.5e-9)
    ap.add_argument("--radio_j_per_byte", type=float, default=1.0e-6)
    args = ap.parse_args()

    out_dir = Path(args.out) / "csv"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = out_dir / "energy_model.csv"

    payloads = [16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["payload_bytes", "overhead_bytes", "estimated_energy_j"])
        for p in payloads:
            e = estimate_energy_joules(p, args.overhead, cycles_per_byte=args.cycles_per_byte, cpu_j_per_cycle=args.cpu_j_per_cycle, radio_j_per_byte=args.radio_j_per_byte)
            w.writerow([p, args.overhead, f"{e:.6e}"])

    print(f"✓ energy_model.csv generated at {out_csv}")
    print("Note: This is an analytic estimate (no hardware required).")

if __name__ == "__main__":
    main()
