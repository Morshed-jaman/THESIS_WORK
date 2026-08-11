from __future__ import annotations

import argparse
import csv
import os
import random
import socket
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from centralhub.framework.access_control import AccessControlError, AccessController
from centralhub.framework.secure import SecureFramework


def _ensure_out(out_dir: str | Path) -> Path:
    out = Path(out_dir)
    (out / "csv").mkdir(parents=True, exist_ok=True)
    (out / "graphs").mkdir(parents=True, exist_ok=True)
    return out


def _parse_counts(raw: str) -> List[int]:
    return [int(part.strip()) for part in raw.split(",") if part.strip()]


def _p95(values: List[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return ordered[index]


def _mean(values: List[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _policy() -> Dict[str, Any]:
    return {
        "default_decision": "deny",
        "role_defaults": {
            "device": {"publish": [], "subscribe": []},
            "server": {"publish": ["*"], "subscribe": ["*"]},
        },
        "actors": {
            "stress-device-*": {"role": "device", "publish": ["stress/medical/*"]},
            "stress-server": {"role": "server"},
        },
    }


def _try_mqtt(broker: str, port: int) -> Tuple[Any, bool]:
    try:
        with socket.create_connection((broker, port), timeout=1.0):
            pass
    except OSError:
        return None, False

    try:
        import paho.mqtt.client as mqtt

        client = mqtt.Client()
        client.connect(broker, port, keepalive=30)
        return client, True
    except Exception:
        return None, False


def _plot_metric(rows: List[Dict[str, Any]], key: str, ylabel: str, title: str, out_path: Path) -> None:
    xs = [int(row["device_count"]) for row in rows]
    ys = [float(row[key]) for row in rows]
    plt.figure()
    plt.plot(xs, ys, marker="o")
    plt.xlabel("Virtual devices")
    plt.ylabel(ylabel)
    plt.title(title)
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()


def run_scalability_stress(
    *,
    out_dir: str | Path = "evaluation",
    device_counts: Iterable[int] = (10, 50, 100, 500),
    messages_per_device: int = 5,
    payload_sizes: Iterable[int] = (64, 128, 256, 1024, 4096),
    seed: int = 212016,
    mqtt_mode: bool = False,
    broker: str = "127.0.0.1",
    port: int = 1883,
    unauthorized_rate: float = 0.02,
) -> Dict[str, Path]:
    out = _ensure_out(out_dir)
    rng = random.Random(seed)
    rows: List[Dict[str, Any]] = []
    payload_options = list(payload_sizes)

    mqtt_client = None
    broker_available = False
    if mqtt_mode:
        mqtt_client, broker_available = _try_mqtt(broker, port)

    for device_count in device_counts:
        fw = SecureFramework(access_controller=AccessController(policy=_policy()))
        timings: List[float] = []
        payload_seen: List[int] = []
        rejection_count = 0
        mqtt_publish_failures = 0
        accepted_count = 0
        started = time.perf_counter()

        for device_index in range(1, int(device_count) + 1):
            device_id = f"stress-device-{device_index:03d}"
            for seq in range(1, max(1, messages_per_device) + 1):
                payload_size = rng.choice(payload_options)
                payload = bytes([device_index % 251]) * payload_size
                patient_group = f"p{((device_index - 1) % 25) + 1:03d}"
                authorized = rng.random() >= unauthorized_rate
                topic = f"stress/medical/{patient_group}/telemetry" if authorized else f"stress/blocked/{patient_group}/telemetry"

                try:
                    t0 = time.perf_counter()
                    secure_payload = fw.encrypt(
                        real_device_id=device_id,
                        topic=topic,
                        plaintext=payload,
                        seq=seq,
                        content_type="application/octet-stream",
                        patient_id=patient_group,
                        critical=False,
                    )
                    if broker_available and mqtt_client is not None:
                        info = mqtt_client.publish(topic, secure_payload)
                        if getattr(info, "rc", 0) != 0:
                            mqtt_publish_failures += 1
                    t1 = time.perf_counter()
                    timings.append((t1 - t0) * 1000.0)
                    payload_seen.append(payload_size)
                    accepted_count += 1
                except AccessControlError:
                    rejection_count += 1

        elapsed = max(time.perf_counter() - started, 1e-9)
        requested_total = int(device_count) * max(1, messages_per_device)
        mode = "mqtt" if broker_available else ("offline_fallback" if mqtt_mode else "offline")
        rows.append(
            {
                "device_count": int(device_count),
                "messages_per_device": max(1, messages_per_device),
                "requested_messages": requested_total,
                "accepted_messages": accepted_count,
                "broker_mode": mode,
                "broker_available": int(broker_available),
                "mean_latency_ms": f"{_mean(timings):.6f}",
                "p95_latency_ms": f"{_p95(timings):.6f}",
                "throughput_msgs_per_s": f"{accepted_count / elapsed:.6f}",
                "rejection_count": rejection_count,
                "message_loss_estimate": mqtt_publish_failures,
                "payload_min_bytes": min(payload_seen) if payload_seen else 0,
                "payload_max_bytes": max(payload_seen) if payload_seen else 0,
                "payload_mean_bytes": f"{_mean([float(v) for v in payload_seen]):.3f}",
            }
        )

    if mqtt_client is not None:
        try:
            mqtt_client.disconnect()
        except Exception:
            pass

    csv_path = out / "csv" / "scalability_stress_results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    graph_paths = {
        "mean_latency": out / "graphs" / "scalability_mean_latency.png",
        "p95_latency": out / "graphs" / "scalability_p95_latency.png",
        "throughput": out / "graphs" / "scalability_throughput.png",
        "rejection_count": out / "graphs" / "scalability_rejection_count.png",
        "message_loss_estimate": out / "graphs" / "scalability_message_loss_estimate.png",
    }
    _plot_metric(rows, "mean_latency_ms", "Mean latency (ms)", "Mean publish/encrypt latency", graph_paths["mean_latency"])
    _plot_metric(rows, "p95_latency_ms", "P95 latency (ms)", "P95 publish/encrypt latency", graph_paths["p95_latency"])
    _plot_metric(rows, "throughput_msgs_per_s", "Throughput (messages/s)", "Scalability throughput", graph_paths["throughput"])
    _plot_metric(rows, "rejection_count", "Rejected messages", "Authorization rejection count", graph_paths["rejection_count"])
    _plot_metric(rows, "message_loss_estimate", "Estimated lost messages", "MQTT publish loss estimate", graph_paths["message_loss_estimate"])

    return {"csv": csv_path, **graph_paths}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="evaluation")
    parser.add_argument("--device-counts", default="10,50,100,500")
    parser.add_argument("--messages-per-device", type=int, default=5)
    parser.add_argument("--payload-sizes", default="64,128,256,1024,4096")
    parser.add_argument("--seed", type=int, default=212016)
    parser.add_argument("--mqtt", action="store_true", help="Try MQTT publish mode; falls back to offline if broker is unavailable.")
    parser.add_argument("--broker", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1883)
    parser.add_argument("--unauthorized-rate", type=float, default=0.02)
    args = parser.parse_args()

    paths = run_scalability_stress(
        out_dir=args.out,
        device_counts=_parse_counts(args.device_counts),
        messages_per_device=args.messages_per_device,
        payload_sizes=_parse_counts(args.payload_sizes),
        seed=args.seed,
        mqtt_mode=args.mqtt,
        broker=args.broker,
        port=args.port,
        unauthorized_rate=args.unauthorized_rate,
    )
    print(f"scalability_stress_results.csv generated at {paths['csv']}")
    print(f"scalability graphs generated under {Path(args.out) / 'graphs'}")


if __name__ == "__main__":
    main()

