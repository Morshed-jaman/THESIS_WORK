"""DEPRECATED: superseded by on-device firmware in esp32_firmware/. Kept for reference only."""

from __future__ import annotations

import json
import sys
import time
from typing import Any

import paho.mqtt.client as mqtt
import serial
from serial.serialutil import SerialException

from centralhub.framework.secure import SecureFramework

SERIAL_PORT = "COM9"
BAUD_RATE = 115200
MQTT_BROKER = "127.0.0.1"
MQTT_PORT = 1883
SECURE_TOPIC = "iomt/sensor/secure"
SERIAL_PREFIX = "SENSOR_JSON:"

# The trusted local link is USB Serial from the ESP32 sensor node.
# The Python gateway is a trusted edge security gateway.
# The Mosquitto broker is the untrusted forwarding layer and should see ciphertext only.

DEVICE_ID = "esp32_medical_node_01"
PATIENT_ID = "patient_demo_01"
CONTENT_TYPE = "application/json"
CRITICAL = True


def log(message: str) -> None:
    """Print one clear gateway log line for thesis demo outputs."""
    print(f"[Trusted Edge Gateway] {message}", flush=True)


def parse_serial_packet(line: str) -> dict[str, Any]:
    """Parse a trusted serial line from the ESP32 and validate its JSON payload."""
    if not line.startswith(SERIAL_PREFIX):
        raise ValueError(f"line does not start with {SERIAL_PREFIX}")

    payload_text = line[len(SERIAL_PREFIX) :].strip()
    if not payload_text:
        raise ValueError("no JSON payload found after SENSOR_JSON:")

    try:
        packet = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON payload: {exc}") from exc

    if not isinstance(packet, dict):
        raise ValueError("sensor payload must be a JSON object")

    return packet


def extract_sequence_number(packet: dict[str, Any]) -> int:
    """Read sequence_number from the ESP32 packet and ensure it is an integer."""
    if "sequence_number" not in packet:
        raise ValueError("serial JSON payload is missing sequence_number")

    try:
        sequence_number = int(packet["sequence_number"])
    except (TypeError, ValueError) as exc:
        raise ValueError("sequence_number must be an integer") from exc

    if sequence_number < 0:
        raise ValueError("sequence_number must be zero or greater")

    return sequence_number


def to_compact_json_bytes(packet: dict[str, Any]) -> bytes:
    """Serialize the sensor packet as compact UTF-8 JSON bytes before encryption."""
    return json.dumps(packet, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def open_serial_port() -> serial.Serial:
    """Open the trusted USB serial port from the ESP32 sensor node."""
    try:
        return serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=2)
    except SerialException as exc:
        log(f"ERROR: serial port unavailable: {exc}")
        sys.exit(1)


def main() -> None:
    secure_framework = SecureFramework()
    client = mqtt.Client()

    def on_connect(
        client: mqtt.Client,
        userdata: object,
        flags: object,
        reason_code: object,
        properties: object,
    ) -> None:
        if getattr(reason_code, "is_failure", False):
            log(f"ERROR: MQTT connection failed: {reason_code}")
            return

        log(f"connected to MQTT broker {MQTT_BROKER}:{MQTT_PORT}")
        log(f"publishing encrypted packets to secure topic '{SECURE_TOPIC}'")

    def on_disconnect(
        client: mqtt.Client,
        userdata: object,
        disconnect_flags: object,
        reason_code: object,
        properties: object,
    ) -> None:
        if getattr(reason_code, "is_failure", False):
            log(f"ERROR: unexpected MQTT disconnect: {reason_code}")
        else:
            log("MQTT disconnected cleanly")

    client.on_connect = on_connect
    client.on_disconnect = on_disconnect

    log("trusted edge gateway starting")
    log(f"opening trusted USB serial link {SERIAL_PORT} at {BAUD_RATE}")
    log(f"connecting to MQTT broker {MQTT_BROKER}:{MQTT_PORT}")

    try:
        client.connect(MQTT_BROKER, MQTT_PORT, keepalive=60)
    except Exception as exc:
        log(f"ERROR: failed to connect to MQTT broker: {exc}")
        sys.exit(1)

    client.loop_start()
    serial_conn = open_serial_port()

    try:
        while True:
            try:
                raw_line = serial_conn.readline().decode("utf-8-sig", errors="replace").strip()
            except SerialException as exc:
                log(f"ERROR: serial read failed: {exc}")
                time.sleep(1)
                continue

            if not raw_line:
                continue

            # Ignore ESP32 debug/status lines.
            # Only process real sensor packets.
            if not raw_line.startswith(SERIAL_PREFIX):
                continue

            try:
                packet = parse_serial_packet(raw_line)
                sequence_number = extract_sequence_number(packet)
                plaintext = to_compact_json_bytes(packet)

                encrypted_payload = secure_framework.encrypt(
                    real_device_id=DEVICE_ID,
                    topic=SECURE_TOPIC,
                    plaintext=plaintext,
                    seq=sequence_number,
                    content_type=CONTENT_TYPE,
                    patient_id=PATIENT_ID,
                    critical=CRITICAL,
                )

                result = client.publish(SECURE_TOPIC, encrypted_payload)

                if result.rc != mqtt.MQTT_ERR_SUCCESS:
                    raise RuntimeError(f"MQTT publish returned rc={result.rc}")

                log("Raw sensor data received from trusted Serial link")
                log("Encrypted packet published to secure MQTT topic")
                log(f"Sequence: {sequence_number}")

            except ValueError as exc:
                log(f"ERROR: invalid SENSOR_JSON payload: {exc}")
            except RuntimeError as exc:
                log(f"ERROR: MQTT publish failure: {exc}")
            except Exception as exc:
                log(f"ERROR: unexpected processing failure: {exc}")

    except KeyboardInterrupt:
        log("shutting down trusted edge gateway")
    finally:
        try:
            serial_conn.close()
        except Exception:
            pass
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
