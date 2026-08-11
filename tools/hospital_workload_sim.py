from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from centralhub.framework.access_control import AccessController
from centralhub.framework.key_lifecycle import KeyLifecycleManager
from centralhub.framework.secure import SecureFramework


MESSAGE_WEIGHTS: List[Tuple[str, float]] = [
    ("ecg_heart_rate", 0.45),
    ("temperature_spo2", 0.30),
    ("critical_alert", 0.10),
    ("medical_report_blob", 0.15),
]


def _ensure_out(out_dir: str | Path) -> Path:
    out = Path(out_dir)
    (out / "csv").mkdir(parents=True, exist_ok=True)
    (out / "graphs").mkdir(parents=True, exist_ok=True)
    (out / "state").mkdir(parents=True, exist_ok=True)
    return out


def _weighted_type(rng: random.Random) -> str:
    roll = rng.random()
    acc = 0.0
    for name, weight in MESSAGE_WEIGHTS:
        acc += weight
        if roll <= acc:
            return name
    return MESSAGE_WEIGHTS[-1][0]


def _randbytes(rng: random.Random, size: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(size))


def _payload_for(message_type: str, rng: random.Random, patient_id: str) -> Tuple[bytes, str, bool, str]:
    if message_type == "ecg_heart_rate":
        samples = [rng.randint(58, 118) for _ in range(8)]
        payload = {
            "patient": patient_id,
            "hr_bpm": samples[-1],
            "ecg_window": samples,
            "lead": "II",
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8"), "application/json", False, "ecg"

    if message_type == "temperature_spo2":
        payload = {
            "patient": patient_id,
            "temp_c": round(rng.uniform(36.1, 38.4), 2),
            "spo2": rng.randint(92, 100),
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8"), "application/json", False, "vitals"

    if message_type == "critical_alert":
        payload = {
            "patient": patient_id,
            "severity": "critical",
            "code": rng.choice(["tachycardia", "hypoxia", "fall_detected", "arrhythmia"]),
            "priority": 1,
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8"), "application/json", True, "alerts"

    blob_size = rng.choice([1536, 2048, 4096, 6144])
    return _randbytes(rng, blob_size), "application/octet-stream", False, "reports"


def _hospital_policy(device_patient: Dict[str, str]) -> Dict[str, Any]:
    actors: Dict[str, Any] = {
        "central-server": {"role": "server", "subscribe": ["hospital/patient/+/#"]},
        "doctor-heart": {"role": "doctor", "subscribe": ["hospital/patient/+/ecg", "hospital/patient/+/vitals", "hospital/patient/+/alerts"]},
    }
    for device_id, patient_id in device_patient.items():
        actors[device_id] = {"role": "device", "publish": [f"hospital/patient/{patient_id}/#"]}
    return {
        "default_decision": "deny",
        "role_defaults": {
            "device": {"publish": [], "subscribe": []},
            "doctor": {"publish": [], "subscribe": []},
            "server": {"publish": ["*"], "subscribe": ["*"]},
        },
        "actors": actors,
    }


def _plot_line(values: List[float], ylabel: str, title: str, out_path: Path) -> None:
    plt.figure()
    plt.plot(range(1, len(values) + 1), values, marker=".", linewidth=1)
    plt.xlabel("Message index")
    plt.ylabel(ylabel)
    plt.title(title)
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()


def _plot_distribution(counter: Counter, out_path: Path) -> None:
    labels = list(counter.keys())
    values = [counter[label] for label in labels]
    plt.figure()
    plt.bar(labels, values)
    plt.xlabel("Message type")
    plt.ylabel("Count")
    plt.title("Hospital workload message type distribution")
    plt.xticks(rotation=20, ha="right")
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()


def run_hospital_workload(
    *,
    out_dir: str | Path = "evaluation",
    message_count: int = 120,
    device_count: int = 8,
    seed: int = 212016,
) -> Dict[str, Path]:
    out = _ensure_out(out_dir)
    rng = random.Random(seed)
    devices = [f"hospital-device-{idx:03d}" for idx in range(1, device_count + 1)]
    patients = [f"patient{idx:03d}" for idx in range(1, device_count + 1)]
    device_patient = dict(zip(devices, patients))

    policy = _hospital_policy(device_patient)
    policy_path = out / "state" / "hospital_access_policy.json"
    policy_path.write_text(json.dumps(policy, indent=2, sort_keys=True), encoding="utf-8")

    lifecycle = KeyLifecycleManager(out / "state" / "hospital_key_lifecycle.json", allow_unknown=False)
    for device_id in devices:
        lifecycle.onboard_device(device_id, metadata={"assigned_patient": device_patient[device_id]})

    fw = SecureFramework(access_controller=AccessController(policy=policy), lifecycle=lifecycle)
    seq_by_device: Dict[str, int] = defaultdict(int)
    rows: List[Dict[str, Any]] = []

    for idx in range(1, max(1, message_count) + 1):
        device_id = rng.choice(devices)
        patient_id = device_patient[device_id]
        message_type = _weighted_type(rng)
        plaintext, content_type, critical, suffix = _payload_for(message_type, rng, patient_id)
        topic = f"hospital/patient/{patient_id}/{suffix}"
        seq_by_device[device_id] += 1
        seq = seq_by_device[device_id]

        started = time.perf_counter()
        error = ""
        accepted = 0
        envelope_bytes = 0
        encrypt_ms = 0.0
        decrypt_ms = 0.0
        mode = "REJECTED"
        try:
            enc_start = time.perf_counter()
            payload = fw.encrypt(
                real_device_id=device_id,
                topic=topic,
                plaintext=plaintext,
                seq=seq,
                content_type=content_type,
                patient_id=patient_id,
                critical=critical,
            )
            enc_end = time.perf_counter()
            fw.decrypt_and_validate(payload, expected_topic=topic, subscriber_id="central-server")
            dec_end = time.perf_counter()
            envelope = json.loads(payload.decode("utf-8"))
            mode = str(envelope.get("mode", "UNKNOWN"))
            envelope_bytes = len(payload)
            encrypt_ms = (enc_end - enc_start) * 1000.0
            decrypt_ms = (dec_end - enc_end) * 1000.0
            accepted = 1
        except Exception as exc:
            error = str(exc)
        finished = time.perf_counter()

        payload_bytes = len(plaintext)
        overhead_bytes = max(0, envelope_bytes - payload_bytes) if accepted else 0
        overhead_percent = (overhead_bytes / payload_bytes * 100.0) if payload_bytes else 0.0
        rows.append(
            {
                "message_index": idx,
                "device_id": device_id,
                "patient_id": patient_id,
                "topic": topic,
                "message_type": message_type,
                "mode": mode,
                "critical": int(critical),
                "payload_bytes": payload_bytes,
                "envelope_bytes": envelope_bytes,
                "overhead_bytes": overhead_bytes,
                "overhead_percent": f"{overhead_percent:.3f}",
                "encrypt_ms": f"{encrypt_ms:.6f}",
                "decrypt_ms": f"{decrypt_ms:.6f}",
                "total_latency_ms": f"{(finished - started) * 1000.0:.6f}",
                "accepted": accepted,
                "error": error,
            }
        )

    csv_path = out / "csv" / "hospital_workload_results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    accepted_rows = [row for row in rows if int(row["accepted"]) == 1]
    latencies = [float(row["total_latency_ms"]) for row in accepted_rows]
    payload_sizes = [float(row["payload_bytes"]) for row in accepted_rows]
    overheads = [float(row["overhead_percent"]) for row in accepted_rows]
    distribution = Counter(row["message_type"] for row in rows)

    graph_paths = {
        "latency": out / "graphs" / "hospital_latency.png",
        "payload_size": out / "graphs" / "hospital_payload_size.png",
        "overhead_percent": out / "graphs" / "hospital_overhead_percent.png",
        "message_distribution": out / "graphs" / "hospital_message_distribution.png",
    }
    _plot_line(latencies, "Latency (ms)", "Hospital workload secure message latency", graph_paths["latency"])
    _plot_line(payload_sizes, "Payload bytes", "Hospital workload payload sizes", graph_paths["payload_size"])
    _plot_line(overheads, "Overhead (%)", "Hospital workload overhead percentage", graph_paths["overhead_percent"])
    _plot_distribution(distribution, graph_paths["message_distribution"])

    return {"csv": csv_path, **graph_paths}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="evaluation")
    parser.add_argument("--messages", type=int, default=120)
    parser.add_argument("--devices", type=int, default=8)
    parser.add_argument("--seed", type=int, default=212016)
    args = parser.parse_args()

    paths = run_hospital_workload(out_dir=args.out, message_count=args.messages, device_count=args.devices, seed=args.seed)
    print(f"hospital_workload_results.csv generated at {paths['csv']}")
    print(f"hospital workload graphs generated under {Path(args.out) / 'graphs'}")


if __name__ == "__main__":
    main()

