from __future__ import annotations

import argparse
import csv
import os
import sys
from pathlib import Path
from typing import Dict

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from centralhub.framework.comparison import comparison_markdown, scoped_conclusion


def _csv_count(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open("r", newline="", encoding="utf-8") as f:
        return sum(1 for _ in csv.DictReader(f))


def _inventory(out: Path) -> Dict[str, int]:
    csv_dir = out / "csv"
    return {
        "benchmarks": _csv_count(csv_dir / "bench_results.csv"),
        "attack_simulation": _csv_count(csv_dir / "attack_results.csv"),
        "hospital_workload": _csv_count(csv_dir / "hospital_workload_results.csv"),
        "hardware_readiness": _csv_count(csv_dir / "hardware_readiness.csv"),
        "scalability_stress": _csv_count(csv_dir / "scalability_stress_results.csv"),
        "energy_model": _csv_count(csv_dir / "energy_model.csv"),
        "aead_comparison": _csv_count(csv_dir / "compare_results.csv"),
    }


def generate_defense_summary(*, out_dir: str | Path = "evaluation") -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    counts = _inventory(out)
    summary_path = out / "defense_summary.md"

    lines = [
        "# Defense Summary",
        "",
        "## Current Prototype Evidence",
        "",
        "The current prototype proves encryption/decryption, MQTT exchange, replay protection, tamper detection, benchmarking, scalability simulation, energy estimation, and CSV/graph based evaluation outputs.",
        "",
        "- Encryption/decryption and tamper detection are covered by the ASCON-ChaCha framework tests and attack simulation.",
        "- MQTT exchange uses direct encrypted publication from the on-device ESP32 to the Mosquitto subscriber.",
        "- Replay protection is enforced with sequence-number sliding windows.",
        "- Benchmarking and energy/scalability evidence remain CSV-driven for repeatability.",
        "",
        "## New Defense-Readiness Extensions",
        "",
        "This extension improves defense-readiness through hospital workload simulation, access control, key lifecycle simulation, scalability stress testing, hardware-readiness estimation, and a scoped comparison against baseline designs.",
        "",
        f"- Hospital workload rows: {counts['hospital_workload']}",
        f"- Hardware readiness rows: {counts['hardware_readiness']}",
        f"- Scalability stress rows: {counts['scalability_stress']}",
        f"- Attack simulation rows: {counts['attack_simulation']}",
        f"- Benchmark rows: {counts['benchmarks']}",
        "",
        "## Important Boundary",
        "",
        "Real ESP32 / ARM Cortex-M deployment remains future work. The hardware-readiness layer estimates memory, timing, and energy using configurable profiles and placeholder columns for later board measurements; it does not claim completed hardware validation.",
        "",
        "## Scoped Baseline Comparison",
        "",
        scoped_conclusion(),
        "",
        comparison_markdown(),
        "",
        "## Defense Position",
        "",
        "The prototype is stronger without changing the thesis core: ASCON-128 still protects session keys/control metadata, ChaCha20-Poly1305 still encrypts medical payloads, identity pseudonymization and associated-data binding remain intact, and the new layers add deployment-facing checks around the existing design.",
    ]
    summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="evaluation")
    args = parser.parse_args()
    path = generate_defense_summary(out_dir=args.out)
    print(f"defense_summary.md generated at {path}")


if __name__ == "__main__":
    main()
