from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path
from statistics import mean
from typing import Any, Dict, Iterable, List

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from centralhub.framework.secure import SecureFramework


DEFAULT_CONFIG = Path(__file__).with_name("hardware_profiles.json")


def estimate_energy_mj(current_ma: float, voltage_v: float, operation_ms: float) -> float:
    return voltage_v * (current_ma / 1000.0) * (operation_ms / 1000.0) * 1000.0


def _load_config(config_path: str | Path | None) -> Dict[str, Any]:
    path = Path(config_path) if config_path else DEFAULT_CONFIG
    return json.loads(path.read_text(encoding="utf-8"))


def _percent(part: float, whole: float) -> float:
    if whole <= 0:
        return 0.0
    return (part / whole) * 100.0


def _measure_framework(payload_bytes: int, iterations: int) -> Dict[str, Any]:
    fw = SecureFramework()
    topic = "hardware/readiness"
    plaintext = b"h" * payload_bytes
    enc_times: List[float] = []
    dec_times: List[float] = []
    envelope_sizes: List[int] = []
    last_envelope: Dict[str, Any] = {}

    for seq in range(1, iterations + 1):
        t0 = time.perf_counter()
        payload = fw.encrypt(
            real_device_id="dev1",
            topic=topic,
            plaintext=plaintext,
            seq=seq,
            content_type="application/octet-stream",
            patient_id="hardware-patient",
            critical=False,
        )
        t1 = time.perf_counter()
        fw.decrypt_and_validate(payload, expected_topic=topic)
        t2 = time.perf_counter()

        enc_times.append(t1 - t0)
        dec_times.append(t2 - t1)
        envelope_sizes.append(len(payload))
        last_envelope = json.loads(payload.decode("utf-8"))

    return {
        "mode": str(last_envelope.get("mode", "UNKNOWN")),
        "envelope_bytes": int(mean(envelope_sizes)),
        "host_encrypt_ms": mean(enc_times) * 1000.0,
        "host_decrypt_ms": mean(dec_times) * 1000.0,
    }


def _rows_for_profiles(
    profiles: Iterable[Dict[str, Any]],
    payload_sizes: Iterable[int],
    *,
    scratch_bytes: int,
    iterations: int,
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    measurements = {payload: _measure_framework(payload, iterations) for payload in payload_sizes}

    for profile in profiles:
        ram_budget_bytes = int(profile.get("ram_kb", 0)) * 1024
        factor = float(profile.get("host_to_target_time_factor", 1.0))
        current_ma = float(profile.get("active_current_ma", 0.0))
        voltage_v = float(profile.get("voltage_v", 0.0))

        for payload_bytes, measured in measurements.items():
            envelope_bytes = int(measured["envelope_bytes"])
            overhead_bytes = max(0, envelope_bytes - payload_bytes)
            estimated_ram_bytes = payload_bytes + envelope_bytes + scratch_bytes
            estimated_encrypt_ms = float(measured["host_encrypt_ms"]) * factor
            estimated_decrypt_ms = float(measured["host_decrypt_ms"]) * factor
            rows.append(
                {
                    "target": profile.get("target", "unknown-target"),
                    "payload_bytes": payload_bytes,
                    "mode": measured["mode"],
                    "payload_buffer_bytes": payload_bytes,
                    "envelope_bytes": envelope_bytes,
                    "overhead_bytes": overhead_bytes,
                    "overhead_percent": f"{_percent(overhead_bytes, payload_bytes):.3f}",
                    "estimated_ram_bytes": estimated_ram_bytes,
                    "ram_budget_bytes": ram_budget_bytes,
                    "ram_budget_percent": f"{_percent(estimated_ram_bytes, ram_budget_bytes):.3f}",
                    "host_encrypt_ms": f"{float(measured['host_encrypt_ms']):.6f}",
                    "host_decrypt_ms": f"{float(measured['host_decrypt_ms']):.6f}",
                    "estimated_encrypt_ms": f"{estimated_encrypt_ms:.6f}",
                    "estimated_decrypt_ms": f"{estimated_decrypt_ms:.6f}",
                    "active_current_ma": f"{current_ma:.3f}",
                    "voltage_v": f"{voltage_v:.3f}",
                    "estimated_encrypt_energy_mj": f"{estimate_energy_mj(current_ma, voltage_v, estimated_encrypt_ms):.9f}",
                    "estimated_decrypt_energy_mj": f"{estimate_energy_mj(current_ma, voltage_v, estimated_decrypt_ms):.9f}",
                    "real_hardware_encrypt_ms": "",
                    "real_hardware_decrypt_ms": "",
                    "notes": profile.get("notes", "Insert real board measurements when available."),
                }
            )
    return rows


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _write_report(path: Path, rows: List[Dict[str, Any]]) -> None:
    targets = sorted({str(row["target"]) for row in rows})
    lines = [
        "# Hardware Readiness Report",
        "",
        "This report estimates whether the existing ASCON-128 and ChaCha20-Poly1305 message framework is ready for ESP32 / ARM Cortex-M style evaluation.",
        "",
        "No ESP32 or ARM Cortex-M hardware run is claimed here. Host timing, analytic RAM estimates, and configurable current/voltage values are used as placeholders so real board values can be inserted later.",
        "",
        "## Outputs",
        "",
        "- CSV: `evaluation/csv/hardware_readiness.csv`",
        "- Real hardware placeholder columns: `real_hardware_encrypt_ms`, `real_hardware_decrypt_ms`",
        "",
        "## Target Profiles",
        "",
        "| Target | Payload Range | Estimated RAM Range | Estimated Encrypt Range | Estimated Decrypt Range |",
        "| --- | --- | --- | --- | --- |",
    ]
    for target in targets:
        subset = [row for row in rows if row["target"] == target]
        payloads = [int(row["payload_bytes"]) for row in subset]
        rams = [int(row["estimated_ram_bytes"]) for row in subset]
        enc = [float(row["estimated_encrypt_ms"]) for row in subset]
        dec = [float(row["estimated_decrypt_ms"]) for row in subset]
        lines.append(
            f"| {target} | {min(payloads)}-{max(payloads)} bytes | {min(rams)}-{max(rams)} bytes | {min(enc):.4f}-{max(enc):.4f} ms | {min(dec):.4f}-{max(dec):.4f} ms |"
        )

    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "The estimator tracks payload buffer size, serialized envelope size, fixed scratch memory, operation time, and active-mode energy. These are deployment-readiness estimates only; real hardware deployment remains future work, and final claims require flashing the same message format to target hardware and replacing the placeholder columns with measured values.",
        ]
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_hardware_readiness(
    *,
    out_dir: str | Path = "evaluation",
    config_path: str | Path | None = None,
    iterations: int = 5,
    payload_sizes: Iterable[int] | None = None,
    profiles: Iterable[Dict[str, Any]] | None = None,
) -> Dict[str, Path]:
    config = _load_config(config_path)
    selected_payloads = list(payload_sizes or config.get("payload_sizes", [64, 128, 256, 512, 1024]))
    selected_profiles = list(profiles or config.get("profiles", []))
    scratch_bytes = int(config.get("scratch_bytes", 768))
    if not selected_profiles:
        raise ValueError("at least one hardware profile is required")

    rows = _rows_for_profiles(
        selected_profiles,
        selected_payloads,
        scratch_bytes=scratch_bytes,
        iterations=max(1, iterations),
    )
    out = Path(out_dir)
    csv_path = out / "csv" / "hardware_readiness.csv"
    report_path = out / "hardware_readiness_report.md"
    _write_csv(csv_path, rows)
    _write_report(report_path, rows)
    return {"csv": csv_path, "report": report_path}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="evaluation")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--iterations", type=int, default=5)
    args = parser.parse_args()

    paths = generate_hardware_readiness(out_dir=args.out, config_path=args.config, iterations=args.iterations)
    print(f"hardware_readiness.csv generated at {paths['csv']}")
    print(f"hardware_readiness_report.md generated at {paths['report']}")


if __name__ == "__main__":
    main()
