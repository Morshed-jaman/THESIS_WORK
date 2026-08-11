from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import socket
import ssl
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from statistics import mean
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, os.path.abspath(PROJECT_ROOT))

from tools.hybrid_adapter import DEFAULT_TOPIC, new_hybrid_adapter


PAYLOAD_SIZES = [32, 128, 512, 1024, 2048, 4096, 8192]
CSV_COLUMNS = [
    "scheme",
    "payload_bytes",
    "connect_ms",
    "encrypt_ms",
    "publish_ms",
    "decrypt_ms",
    "total_latency_ms",
    "overhead_bytes",
    "throughput_msg_s",
    "replay_rejected",
    "tamper_rejected",
    "broker_plaintext_visible",
    "notes",
]

PLAIN_MQTT = "Plain MQTT"
TLS_ONLY = "TLS-only MQTT"
HYBRID = "My Hybrid Prototype"
TLS_HYBRID = "TLS + My Hybrid Prototype"
SCHEMES = [PLAIN_MQTT, TLS_ONLY, HYBRID, TLS_HYBRID]
DIRECT_TLS_HYBRID_SCHEMES = [TLS_ONLY, HYBRID]
SCHEME_COLORS = {
    PLAIN_MQTT: "#6b7280",
    TLS_ONLY: "#1f77b4",
    HYBRID: "#d62728",
    TLS_HYBRID: "#2ca02c",
}
SCHEME_MARKERS = {
    PLAIN_MQTT: "o",
    TLS_ONLY: "s",
    HYBRID: "D",
    TLS_HYBRID: "^",
}


@dataclass(frozen=True)
class MqttConfig:
    broker: str
    plain_port: int
    tls_port: int
    topic: str
    qos: int
    timeout: float
    tls_ca_cert: str
    tls_certfile: str
    tls_keyfile: str
    tls_insecure: bool


@dataclass(frozen=True)
class MqttStatus:
    available: bool
    notes: str


def _fmt(value: Optional[float]) -> str:
    return "" if value is None else f"{value:.6f}"


def _bool(value: bool) -> str:
    return "true" if value else "false"


def _payload(size: int, seq: int) -> bytes:
    seed = f"medical-payload|size={size}|seq={seq}|".encode("utf-8")
    repeated = seed * ((size // len(seed)) + 1)
    return repeated[:size]


def _try_import_mqtt():
    try:
        import paho.mqtt.client as mqtt

        return mqtt, None
    except Exception as exc:
        return None, f"paho-mqtt unavailable: {exc}"


def _path_exists_if_set(raw: str) -> Tuple[bool, str]:
    if not raw:
        return True, ""
    path = Path(raw)
    if path.exists():
        return True, ""
    return False, f"TLS certificate file missing: {path}"


def _tls_context(config: MqttConfig) -> Tuple[Optional[ssl.SSLContext], str]:
    for raw in (config.tls_ca_cert, config.tls_certfile, config.tls_keyfile):
        ok, note = _path_exists_if_set(raw)
        if not ok:
            return None, note

    try:
        context = ssl.create_default_context(cafile=config.tls_ca_cert or None)
        if config.tls_insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if config.tls_certfile or config.tls_keyfile:
            if not (config.tls_certfile and config.tls_keyfile):
                return None, "TLS client certificate and key must be provided together"
            context.load_cert_chain(config.tls_certfile, config.tls_keyfile)
        return context, ""
    except Exception as exc:
        return None, f"TLS context unavailable: {exc}"


def _open_port(host: str, port: int, timeout: float) -> Tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, ""
    except OSError as exc:
        return False, f"broker unavailable at {host}:{port}: {exc}"


def probe_mqtt(config: MqttConfig, *, tls_enabled: bool) -> MqttStatus:
    mqtt, import_note = _try_import_mqtt()
    if mqtt is None:
        return MqttStatus(False, import_note or "paho-mqtt unavailable")

    port = config.tls_port if tls_enabled else config.plain_port
    open_ok, open_note = _open_port(config.broker, port, config.timeout)
    if not open_ok:
        return MqttStatus(False, open_note)

    context = None
    if tls_enabled:
        context, note = _tls_context(config)
        if context is None:
            return MqttStatus(False, note)

    client = mqtt.Client(protocol=mqtt.MQTTv311)
    if context is not None:
        client.tls_set_context(context)

    try:
        client.connect(config.broker, port, keepalive=30)
        client.disconnect()
        return MqttStatus(True, "available")
    except Exception as exc:
        return MqttStatus(False, f"MQTT {'TLS ' if tls_enabled else ''}connect failed: {exc}")


def publish_payload(config: MqttConfig, *, tls_enabled: bool, payload: bytes) -> Tuple[float, float]:
    mqtt, import_note = _try_import_mqtt()
    if mqtt is None:
        raise RuntimeError(import_note or "paho-mqtt unavailable")

    port = config.tls_port if tls_enabled else config.plain_port
    context = None
    if tls_enabled:
        context, note = _tls_context(config)
        if context is None:
            raise RuntimeError(note)

    client = mqtt.Client(protocol=mqtt.MQTTv311)
    if context is not None:
        client.tls_set_context(context)

    connect_start = time.perf_counter()
    client.connect(config.broker, port, keepalive=30)
    connect_ms = (time.perf_counter() - connect_start) * 1000.0

    client.loop_start()
    try:
        publish_start = time.perf_counter()
        info = client.publish(config.topic, payload, qos=config.qos)
        info.wait_for_publish(timeout=config.timeout)
        publish_ms = (time.perf_counter() - publish_start) * 1000.0
        if not info.is_published():
            raise TimeoutError("publish did not complete before timeout")
        if getattr(info, "rc", 0) != 0:
            raise RuntimeError(f"MQTT publish returned rc={info.rc}")
        return connect_ms, publish_ms
    finally:
        try:
            client.disconnect()
        finally:
            client.loop_stop()


def tamper_envelope(encrypted_payload: bytes) -> bytes:
    env = json.loads(encrypted_payload.decode("utf-8"))
    field = "payload_ct" if "payload_ct" in env else "ciphertext"
    raw = bytearray(base64.b64decode(env[field].encode("ascii")))
    if raw:
        raw[0] ^= 0x01
    env[field] = base64.b64encode(bytes(raw)).decode("ascii")
    return json.dumps(env, separators=(",", ":")).encode("utf-8")


def hybrid_security_checks(size: int) -> Tuple[bool, bool, str]:
    payload = _payload(size, seq=900001)
    adapter = new_hybrid_adapter()
    encrypted = adapter.encrypt_for_publish(payload, seq=900001, topic=DEFAULT_TOPIC)

    try:
        _, _, decrypted = adapter.decrypt_from_publish(encrypted, expected_topic=DEFAULT_TOPIC)
        if decrypted != payload:
            return False, False, "hybrid decrypt mismatch during security check"
    except Exception as exc:
        return False, False, f"hybrid valid decrypt failed: {exc}"

    replay_rejected = False
    try:
        adapter.decrypt_from_publish(encrypted, expected_topic=DEFAULT_TOPIC)
    except Exception:
        replay_rejected = True

    tamper_rejected = False
    try:
        tampered = tamper_envelope(encrypted)
        fresh_receiver = new_hybrid_adapter()
        fresh_receiver.decrypt_from_publish(tampered, expected_topic=DEFAULT_TOPIC)
    except Exception:
        tamper_rejected = True

    return replay_rejected, tamper_rejected, "ok"


def skipped_row(
    *,
    scheme: str,
    payload_bytes: int,
    broker_plaintext_visible: bool,
    notes: str,
    replay_rejected: bool = False,
    tamper_rejected: bool = False,
) -> Dict[str, str]:
    return {
        "scheme": scheme,
        "payload_bytes": str(payload_bytes),
        "connect_ms": "",
        "encrypt_ms": "",
        "publish_ms": "",
        "decrypt_ms": "",
        "total_latency_ms": "",
        "overhead_bytes": "",
        "throughput_msg_s": "",
        "replay_rejected": _bool(replay_rejected),
        "tamper_rejected": _bool(tamper_rejected),
        "broker_plaintext_visible": _bool(broker_plaintext_visible),
        "notes": f"skipped: {notes}",
    }


def network_baseline_row(
    *,
    scheme: str,
    payload_bytes: int,
    config: MqttConfig,
    tls_enabled: bool,
    iters: int,
    broker_plaintext_visible: bool,
) -> Dict[str, str]:
    connect_values: List[float] = []
    publish_values: List[float] = []
    total_values: List[float] = []
    failures: List[str] = []

    wall_start = time.perf_counter()
    for idx in range(max(1, iters)):
        payload = _payload(payload_bytes, seq=idx + 1)
        try:
            connect_ms, publish_ms = publish_payload(config, tls_enabled=tls_enabled, payload=payload)
            connect_values.append(connect_ms)
            publish_values.append(publish_ms)
            total_values.append(connect_ms + publish_ms)
        except Exception as exc:
            failures.append(str(exc))
    wall_elapsed = max(time.perf_counter() - wall_start, 1e-9)

    if not total_values:
        return skipped_row(
            scheme=scheme,
            payload_bytes=payload_bytes,
            broker_plaintext_visible=broker_plaintext_visible,
            notes=failures[0] if failures else "publish test could not run",
        )

    notes = "ok"
    if failures:
        notes = f"partial: {len(total_values)}/{max(1, iters)} publishes succeeded; first failure: {failures[0]}"

    return {
        "scheme": scheme,
        "payload_bytes": str(payload_bytes),
        "connect_ms": _fmt(mean(connect_values)),
        "encrypt_ms": _fmt(0.0),
        "publish_ms": _fmt(mean(publish_values)),
        "decrypt_ms": _fmt(0.0),
        "total_latency_ms": _fmt(mean(total_values)),
        "overhead_bytes": "0",
        "throughput_msg_s": _fmt(len(total_values) / wall_elapsed),
        "replay_rejected": "false",
        "tamper_rejected": "false",
        "broker_plaintext_visible": _bool(broker_plaintext_visible),
        "notes": notes,
    }


def hybrid_row(
    *,
    payload_bytes: int,
    config: MqttConfig,
    tls_enabled: bool,
    mqtt_available: bool,
    mqtt_note: str,
    iters: int,
    replay_rejected: bool,
    tamper_rejected: bool,
) -> Dict[str, str]:
    adapter = new_hybrid_adapter()
    connect_values: List[float] = []
    encrypt_values: List[float] = []
    publish_values: List[float] = []
    decrypt_values: List[float] = []
    total_values: List[float] = []
    overhead_values: List[int] = []
    failures: List[str] = []

    scheme = TLS_HYBRID if tls_enabled else HYBRID
    wall_start = time.perf_counter()
    for idx in range(max(1, iters)):
        seq = payload_bytes * 1000 + idx + (500000 if tls_enabled else 100000)
        payload = _payload(payload_bytes, seq=seq)
        try:
            encrypt_start = time.perf_counter()
            encrypted = adapter.encrypt_for_publish(payload, seq=seq, topic=config.topic)
            encrypt_ms = (time.perf_counter() - encrypt_start) * 1000.0

            connect_ms: Optional[float] = None
            publish_ms: Optional[float] = None
            if mqtt_available:
                connect_ms, publish_ms = publish_payload(config, tls_enabled=tls_enabled, payload=encrypted)

            decrypt_start = time.perf_counter()
            _, _, decrypted = adapter.decrypt_from_publish(encrypted, expected_topic=config.topic)
            decrypt_ms = (time.perf_counter() - decrypt_start) * 1000.0
            if decrypted != payload:
                raise RuntimeError("hybrid decrypt mismatch")

            encrypt_values.append(encrypt_ms)
            decrypt_values.append(decrypt_ms)
            overhead_values.append(len(encrypted) - len(payload))
            if connect_ms is not None:
                connect_values.append(connect_ms)
            if publish_ms is not None:
                publish_values.append(publish_ms)
            total_values.append(encrypt_ms + decrypt_ms + (connect_ms or 0.0) + (publish_ms or 0.0))
        except Exception as exc:
            failures.append(str(exc))
    wall_elapsed = max(time.perf_counter() - wall_start, 1e-9)

    if not total_values:
        return skipped_row(
            scheme=scheme,
            payload_bytes=payload_bytes,
            broker_plaintext_visible=False,
            replay_rejected=replay_rejected,
            tamper_rejected=tamper_rejected,
            notes=failures[0] if failures else "hybrid prototype test could not run",
        )

    notes = "ok"
    if not mqtt_available:
        notes = f"partial: MQTT publish skipped because {mqtt_note}; measured existing hybrid encrypt/decrypt path only"
    elif failures:
        notes = f"partial: {len(total_values)}/{max(1, iters)} hybrid iterations succeeded; first failure: {failures[0]}"

    return {
        "scheme": scheme,
        "payload_bytes": str(payload_bytes),
        "connect_ms": _fmt(mean(connect_values) if connect_values else None),
        "encrypt_ms": _fmt(mean(encrypt_values)),
        "publish_ms": _fmt(mean(publish_values) if publish_values else None),
        "decrypt_ms": _fmt(mean(decrypt_values)),
        "total_latency_ms": _fmt(mean(total_values)),
        "overhead_bytes": str(int(round(mean(overhead_values)))),
        "throughput_msg_s": _fmt(len(total_values) / wall_elapsed),
        "replay_rejected": _bool(replay_rejected),
        "tamper_rejected": _bool(tamper_rejected),
        "broker_plaintext_visible": "false",
        "notes": notes,
    }


def write_csv(path: Path, rows: Sequence[Dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def _numeric(row: Dict[str, str], key: str) -> Optional[float]:
    raw = row.get(key, "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _metric_points(rows: Sequence[Dict[str, str]], *, scheme: str, key: str) -> List[Tuple[int, float]]:
    points = []
    for row in rows:
        if row["scheme"] != scheme:
            continue
        value = _numeric(row, key)
        if value is not None:
            points.append((int(row["payload_bytes"]), value))
    points.sort()
    return points


def plot_metric(rows: Sequence[Dict[str, str]], *, key: str, ylabel: str, title: str, out_path: Path) -> None:
    plt.figure(figsize=(9, 6))
    plotted = False
    for scheme in SCHEMES:
        points = _metric_points(rows, scheme=scheme, key=key)
        if points:
            xs = [point[0] for point in points]
            ys = [point[1] for point in points]
            plt.plot(
                xs,
                ys,
                marker=SCHEME_MARKERS[scheme],
                color=SCHEME_COLORS[scheme],
                linewidth=2,
                label=scheme,
            )
            plotted = True

    plt.xlabel("Payload size (bytes)")
    plt.ylabel(ylabel)
    plt.title(title)
    plt.xscale("log", base=2)
    plt.xticks(PAYLOAD_SIZES, [str(size) for size in PAYLOAD_SIZES], rotation=20, ha="right")
    plt.grid(True, linestyle="--", alpha=0.4)
    if plotted:
        plt.legend()
    else:
        plt.text(0.5, 0.5, "No runnable benchmark data; see CSV notes.", ha="center", va="center", transform=plt.gca().transAxes)
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


def _plot_combined_metric_axis(
    ax: plt.Axes,
    rows: Sequence[Dict[str, str]],
    *,
    key: str,
    ylabel: str,
    title: str,
) -> bool:
    plotted = False
    for scheme in DIRECT_TLS_HYBRID_SCHEMES:
        points = _metric_points(rows, scheme=scheme, key=key)
        if not points:
            continue
        xs = [point[0] for point in points]
        ys = [point[1] for point in points]
        ax.plot(
            xs,
            ys,
            marker=SCHEME_MARKERS[scheme],
            color=SCHEME_COLORS[scheme],
            linewidth=2.2,
            markersize=5,
            label=scheme,
        )
        plotted = True

    ax.set_title(title, fontsize=11, fontweight="bold")
    ax.set_xlabel("Payload size (bytes)")
    ax.set_ylabel(ylabel)
    ax.set_xscale("log", base=2)
    ax.set_xticks(PAYLOAD_SIZES)
    ax.set_xticklabels([str(size) for size in PAYLOAD_SIZES], rotation=25, ha="right")
    ax.grid(True, linestyle="--", alpha=0.35)
    if not plotted:
        ax.text(
            0.5,
            0.5,
            "No runnable benchmark data; see CSV notes.",
            ha="center",
            va="center",
            transform=ax.transAxes,
        )
    return plotted


def plot_combined_tls_vs_hybrid(
    rows: Sequence[Dict[str, str]],
    *,
    out_path: Path,
    replay_rejected: bool,
    tamper_rejected: bool,
) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(13, 9))
    latency_ax, throughput_ax, overhead_ax, feature_ax = axes.ravel()

    _plot_combined_metric_axis(
        latency_ax,
        rows,
        key="total_latency_ms",
        ylabel="Total latency (ms)",
        title="Latency",
    )
    _plot_combined_metric_axis(
        throughput_ax,
        rows,
        key="throughput_msg_s",
        ylabel="Throughput (messages/s)",
        title="Throughput",
    )
    _plot_combined_metric_axis(
        overhead_ax,
        rows,
        key="overhead_bytes",
        ylabel="Application overhead (bytes)",
        title="Payload Overhead",
    )

    features = [
        "TLS channel",
        "Broker plaintext hidden",
        "Replay rejected",
        "Tamper rejected",
    ]
    feature_values = {
        TLS_ONLY: [1, 0, 0, 0],
        HYBRID: [0, 1, int(replay_rejected), int(tamper_rejected)],
    }
    x_positions = list(range(len(features)))
    width = 0.35
    offsets = [-width / 2, width / 2]
    for offset, scheme in zip(offsets, DIRECT_TLS_HYBRID_SCHEMES):
        xs = [x + offset for x in x_positions]
        feature_ax.bar(
            xs,
            feature_values[scheme],
            width=width,
            color=SCHEME_COLORS[scheme],
            label=scheme,
        )

    feature_ax.set_title("Security Features", fontsize=11, fontweight="bold")
    feature_ax.set_ylabel("Feature present")
    feature_ax.set_ylim(0, 1.2)
    feature_ax.set_xticks(x_positions)
    feature_ax.set_xticklabels(features, rotation=18, ha="right")
    feature_ax.set_yticks([0, 1])
    feature_ax.set_yticklabels(["No", "Yes"])
    feature_ax.grid(True, axis="y", linestyle="--", alpha=0.35)

    handles, labels = latency_ax.get_legend_handles_labels()
    if not handles:
        handles, labels = feature_ax.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=2, frameon=False)
    fig.suptitle(
        "TLS-only MQTT vs Proposed Hybrid Prototype: Performance and Security Features",
        fontsize=16,
        fontweight="bold",
    )
    fig.tight_layout(rect=(0, 0.06, 1, 0.94))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=220)
    plt.close(fig)


def plot_security_features(
    *,
    out_path: Path,
    replay_rejected: bool,
    tamper_rejected: bool,
) -> None:
    features = ["Broker plaintext hidden", "Replay rejected", "Tamper rejected"]
    values = {
        PLAIN_MQTT: [0, 0, 0],
        TLS_ONLY: [0, 0, 0],
        HYBRID: [1, int(replay_rejected), int(tamper_rejected)],
        TLS_HYBRID: [1, int(replay_rejected), int(tamper_rejected)],
    }

    x_positions = range(len(features))
    width = 0.18
    offsets = [-1.5 * width, -0.5 * width, 0.5 * width, 1.5 * width]

    plt.figure(figsize=(10, 6))
    for offset, scheme in zip(offsets, SCHEMES):
        xs = [x + offset for x in x_positions]
        plt.bar(xs, values[scheme], width=width, label=scheme)

    plt.xticks(list(x_positions), features, rotation=12, ha="right")
    plt.yticks([0, 1], ["No", "Yes"])
    plt.ylim(0, 1.2)
    plt.ylabel("Feature present")
    plt.title("TLS-only MQTT vs Proposed Hybrid Prototype Security Features")
    plt.grid(True, axis="y", linestyle="--", alpha=0.4)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()


def graph_paths(out_dir: Path) -> Dict[str, Path]:
    return {
        "latency": out_dir / "tls_vs_hybrid_latency.png",
        "overhead": out_dir / "tls_vs_hybrid_overhead.png",
        "throughput": out_dir / "tls_vs_hybrid_throughput.png",
        "security": out_dir / "tls_vs_hybrid_security_features.png",
        "combined": out_dir / "tls_vs_hybrid_combined_performance_features.png",
    }


def write_graphs(
    *,
    rows: Sequence[Dict[str, str]],
    out_dir: Path,
    replay_rejected: bool,
    tamper_rejected: bool,
) -> Dict[str, Path]:
    paths = graph_paths(out_dir)
    plot_metric(
        rows,
        key="total_latency_ms",
        ylabel="Total latency (ms)",
        title="TLS-only MQTT vs Proposed Hybrid Prototype Latency",
        out_path=paths["latency"],
    )
    plot_metric(
        rows,
        key="overhead_bytes",
        ylabel="Application payload overhead (bytes)",
        title="TLS-only MQTT vs Proposed Hybrid Prototype Overhead",
        out_path=paths["overhead"],
    )
    plot_metric(
        rows,
        key="throughput_msg_s",
        ylabel="Throughput (messages/s)",
        title="TLS-only MQTT vs Proposed Hybrid Prototype Throughput",
        out_path=paths["throughput"],
    )
    plot_security_features(
        out_path=paths["security"],
        replay_rejected=replay_rejected,
        tamper_rejected=tamper_rejected,
    )
    plot_combined_tls_vs_hybrid(
        rows,
        out_path=paths["combined"],
        replay_rejected=replay_rejected,
        tamper_rejected=tamper_rejected,
    )
    return paths


def _scheme_notes(rows: Sequence[Dict[str, str]], scheme: str) -> str:
    notes = []
    for row in rows:
        note = row["notes"]
        if note not in notes:
            notes.append(note)
    if not notes:
        return f"- {scheme}: no rows generated"
    if len(notes) == 1:
        return f"- {scheme}: {notes[0]}"
    return f"- {scheme}: multiple notes observed: " + "; ".join(notes[:4])


def write_report(
    *,
    path: Path,
    rows: Sequence[Dict[str, str]],
    csv_path: Path,
    graphs: Dict[str, Path],
    plain_status: MqttStatus,
    tls_status: MqttStatus,
    replay_rejected: bool,
    tamper_rejected: bool,
    security_note: str,
) -> None:
    scheme_rows = {scheme: [row for row in rows if row["scheme"] == scheme] for scheme in SCHEMES}
    lines = [
        "# TLS-only MQTT vs Proposed Hybrid Prototype Summary",
        "",
        "## Compared Modes",
        "",
        "### Plain MQTT Baseline",
        "Plain MQTT sends the MQTT payload without transport-layer encryption and without application payload encryption. In this baseline, the broker receives plaintext medical payloads.",
        "",
        "### TLS-only MQTT Baseline",
        "TLS-only MQTT encrypts the network channel between the MQTT client and broker. This protects data in transit on that channel, but the TLS session terminates at the broker, so the broker can process the MQTT payload as plaintext.",
        "",
        "### My VS Code Hybrid Prototype",
        "The benchmark uses the repository's existing `centralhub.framework.secure.SecureFramework` through `tools/hybrid_adapter.py`. That prototype performs ASCON-based control-plane/session-key protection, ChaCha20-Poly1305 payload encryption, identity pseudonymization, sequence-number replay protection, topic/context binding, and AEAD tag-based tamper detection before MQTT publishing.",
        "",
        "### TLS + My Hybrid Prototype",
        "This optional mode publishes the existing hybrid ciphertext envelope over a TLS MQTT connection when a TLS broker and certificate configuration are available. If TLS is unavailable, rows are marked as skipped in the CSV.",
        "",
        "## Required Thesis Wording",
        "",
        "TLS-only MQTT provides strong channel-level protection between the MQTT client and broker. However, once the TLS session terminates at the broker, the broker can process plaintext MQTT payloads. In contrast, the proposed hybrid prototype encrypts the medical payload before MQTT publishing. Therefore, the broker only forwards ciphertext and cannot access plaintext medical data.",
        "",
        "The proposed hybrid prototype is not intended to replace TLS in all deployments. Instead, it provides an additional payload-level protection layer for MQTT-based medical IoT systems where the broker should not be trusted with plaintext medical data.",
        "",
        "## Security Interpretation",
        "",
        "TLS protects the transport channel between an MQTT client and the MQTT broker. The proposed hybrid prototype protects the payload before it is handed to MQTT. Therefore, TLS-only MQTT still permits broker-side plaintext processing after TLS termination, while the hybrid prototype lets the broker act as an untrusted ciphertext forwarder.",
        "",
        "Replay and tampering are handled at subscriber-side verification through `SecureFramework.decrypt_and_validate`. The subscriber checks the sequence number with the replay window before accepting a message, reconstructs associated data that binds device pseudonym, topic, sequence, timestamp, content type, key id, patient pseudonym, and critical flag, and then verifies the ASCON/ChaCha20-Poly1305 AEAD tags. Replayed messages and modified ciphertext or metadata are rejected before plaintext is delivered.",
        "",
        "## Benchmark Run Notes",
        "",
        f"- Plain MQTT probe: {plain_status.notes}",
        f"- TLS MQTT probe: {tls_status.notes}",
        f"- Hybrid replay rejected: {_bool(replay_rejected)}",
        f"- Hybrid tamper rejected: {_bool(tamper_rejected)}",
        f"- Hybrid security check note: {security_note}",
        _scheme_notes(scheme_rows[PLAIN_MQTT], PLAIN_MQTT),
        _scheme_notes(scheme_rows[TLS_ONLY], TLS_ONLY),
        _scheme_notes(scheme_rows[HYBRID], HYBRID),
        _scheme_notes(scheme_rows[TLS_HYBRID], TLS_HYBRID),
        "",
        "## Outputs",
        "",
        f"- CSV: `{csv_path}`",
        f"- Latency graph: `{graphs['latency']}`",
        f"- Overhead graph: `{graphs['overhead']}`",
        f"- Throughput graph: `{graphs['throughput']}`",
        f"- Security features graph: `{graphs['security']}`",
        f"- Combined graph: `{graphs['combined']}`",
        "",
        "Figure 4.X: TLS-only MQTT compared with the proposed hybrid prototype. TLS protects the transport channel, whereas the proposed hybrid prototype protects the medical payload before publication, ensuring that the MQTT broker forwards only ciphertext.",
        "",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def run_benchmark(*, config: MqttConfig, out_dir: Path, iters: int) -> Tuple[Path, Dict[str, Path], Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "tls_vs_hybrid_prototype_results.csv"
    report_path = out_dir / "tls_vs_hybrid_prototype_summary.md"

    plain_status = probe_mqtt(config, tls_enabled=False)
    tls_status = probe_mqtt(config, tls_enabled=True)
    replay_rejected, tamper_rejected, security_note = hybrid_security_checks(PAYLOAD_SIZES[1])

    rows: List[Dict[str, str]] = []
    for payload_size in PAYLOAD_SIZES:
        if plain_status.available:
            rows.append(
                network_baseline_row(
                    scheme=PLAIN_MQTT,
                    payload_bytes=payload_size,
                    config=config,
                    tls_enabled=False,
                    iters=iters,
                    broker_plaintext_visible=True,
                )
            )
        else:
            rows.append(
                skipped_row(
                    scheme=PLAIN_MQTT,
                    payload_bytes=payload_size,
                    broker_plaintext_visible=True,
                    notes=plain_status.notes,
                )
            )

        if tls_status.available:
            rows.append(
                network_baseline_row(
                    scheme=TLS_ONLY,
                    payload_bytes=payload_size,
                    config=config,
                    tls_enabled=True,
                    iters=iters,
                    broker_plaintext_visible=True,
                )
            )
        else:
            rows.append(
                skipped_row(
                    scheme=TLS_ONLY,
                    payload_bytes=payload_size,
                    broker_plaintext_visible=True,
                    notes=tls_status.notes,
                )
            )

        rows.append(
            hybrid_row(
                payload_bytes=payload_size,
                config=config,
                tls_enabled=False,
                mqtt_available=plain_status.available,
                mqtt_note=plain_status.notes,
                iters=iters,
                replay_rejected=replay_rejected,
                tamper_rejected=tamper_rejected,
            )
        )

        if tls_status.available:
            rows.append(
                hybrid_row(
                    payload_bytes=payload_size,
                    config=config,
                    tls_enabled=True,
                    mqtt_available=True,
                    mqtt_note=tls_status.notes,
                    iters=iters,
                    replay_rejected=replay_rejected,
                    tamper_rejected=tamper_rejected,
                )
            )
        else:
            rows.append(
                skipped_row(
                    scheme=TLS_HYBRID,
                    payload_bytes=payload_size,
                    broker_plaintext_visible=False,
                    replay_rejected=replay_rejected,
                    tamper_rejected=tamper_rejected,
                    notes=tls_status.notes,
                )
            )

    write_csv(csv_path, rows)
    graphs = write_graphs(
        rows=rows,
        out_dir=out_dir,
        replay_rejected=replay_rejected,
        tamper_rejected=tamper_rejected,
    )
    write_report(
        path=report_path,
        rows=rows,
        csv_path=csv_path,
        graphs=graphs,
        plain_status=plain_status,
        tls_status=tls_status,
        replay_rejected=replay_rejected,
        tamper_rejected=tamper_rejected,
        security_note=security_note,
    )
    return csv_path, graphs, report_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default="results")
    parser.add_argument("--broker", default="127.0.0.1")
    parser.add_argument("--plain-port", type=int, default=1883)
    parser.add_argument("--tls-port", type=int, default=8883)
    parser.add_argument("--topic", default=DEFAULT_TOPIC)
    parser.add_argument("--qos", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--iters", type=int, default=5)
    parser.add_argument("--tls-ca-cert", default="")
    parser.add_argument("--tls-certfile", default="")
    parser.add_argument("--tls-keyfile", default="")
    parser.add_argument("--tls-insecure", action="store_true")
    args = parser.parse_args()

    config = MqttConfig(
        broker=args.broker,
        plain_port=args.plain_port,
        tls_port=args.tls_port,
        topic=args.topic,
        qos=args.qos,
        timeout=args.timeout,
        tls_ca_cert=args.tls_ca_cert,
        tls_certfile=args.tls_certfile,
        tls_keyfile=args.tls_keyfile,
        tls_insecure=args.tls_insecure,
    )

    csv_path, graphs, report_path = run_benchmark(config=config, out_dir=Path(args.out_dir), iters=args.iters)

    print(f"CSV generated at {csv_path}")
    print(f"Latency graph generated at {graphs['latency']}")
    print(f"Overhead graph generated at {graphs['overhead']}")
    print(f"Throughput graph generated at {graphs['throughput']}")
    print(f"Security features graph generated at {graphs['security']}")
    print(f"Combined graph generated at {graphs['combined']}")
    print(f"Markdown report generated at {report_path}")


if __name__ == "__main__":
    main()
