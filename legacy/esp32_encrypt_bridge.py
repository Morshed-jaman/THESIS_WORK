"""DEPRECATED: superseded by on-device firmware in esp32_firmware/. Kept for reference only."""

from __future__ import annotations

import json
from typing import Any

import paho.mqtt.client as mqtt

from centralhub.framework.secure import SecureFramework


# MQTT broker used by the local Mosquitto service.
BROKER = "127.0.0.1"
PORT = 1883

# Thesis demo identifiers and MQTT topics.
DEVICE_ID = "esp32_medical_node_01"
PATIENT_ID = "patient_demo_01"
RAW_TOPIC = "iomt/sensor/raw"
SECURE_TOPIC = "iomt/sensor/secure"

# Metadata authenticated by the SecureFramework envelope.
CONTENT_TYPE = "application/json"
CRITICAL = True


def log(message: str) -> None:
    """Print one clear bridge log line for thesis demo screenshots."""
    print(f"[ESP32 Bridge] {message}", flush=True)


def parse_raw_packet(payload: bytes) -> dict[str, Any]:
    """Decode and validate the ESP32 JSON packet received from MQTT."""
    try:
        # utf-8-sig accepts normal UTF-8 and Windows-created UTF-8 files with a BOM.
        text = payload.decode("utf-8-sig").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("raw MQTT payload is not valid UTF-8") from exc

    try:
        packet = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"raw MQTT payload is not valid JSON: {exc}") from exc

    if not isinstance(packet, dict):
        raise ValueError("raw JSON packet must be an object")

    return packet


def extract_sequence_number(packet: dict[str, Any]) -> int:
    """Read sequence_number from the ESP32 packet and ensure it is an integer."""
    if "sequence_number" not in packet:
        raise ValueError("raw JSON packet is missing sequence_number")

    try:
        sequence_number = int(packet["sequence_number"])
    except (TypeError, ValueError) as exc:
        raise ValueError("sequence_number must be an integer") from exc

    if sequence_number < 0:
        raise ValueError("sequence_number must be zero or greater")

    return sequence_number


def to_compact_json_bytes(packet: dict[str, Any]) -> bytes:
    """Convert the sensor packet into compact UTF-8 JSON bytes before encryption."""
    return json.dumps(packet, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def main() -> None:
    secure_framework = SecureFramework()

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

        log(f"bridge started: connected to MQTT broker {BROKER}:{PORT}")
        client.subscribe(RAW_TOPIC)
        log(f"waiting for ESP32 raw packets on topic '{RAW_TOPIC}'")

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
            log("MQTT bridge stopped")

    def on_message(client: mqtt.Client, userdata: object, msg: mqtt.MQTTMessage) -> None:
        log(f"raw packet received from topic '{msg.topic}'")

        try:
            # Stage 1: Parse the incoming ESP32 JSON safely.
            raw_packet = parse_raw_packet(msg.payload)

            # Stage 2: Extract sequence_number for replay protection metadata.
            sequence_number = extract_sequence_number(raw_packet)
            log(f"sequence number: {sequence_number}")

            # Stage 3: Convert the full raw packet into compact JSON bytes.
            plaintext = to_compact_json_bytes(raw_packet)

            # Stage 4: Encrypt with the thesis SecureFramework.
            encrypted_payload = secure_framework.encrypt(
                real_device_id=DEVICE_ID,
                topic=SECURE_TOPIC,
                plaintext=plaintext,
                seq=sequence_number,
                content_type=CONTENT_TYPE,
                patient_id=PATIENT_ID,
                critical=CRITICAL,
            )

            # Stage 5: Publish the encrypted envelope for the existing subscriber.
            result = client.publish(SECURE_TOPIC, encrypted_payload)
            if result.rc != mqtt.MQTT_ERR_SUCCESS:
                log(f"ERROR: encrypted publish failed with MQTT result code {result.rc}")
                return

            log(f"encrypted packet published to topic '{SECURE_TOPIC}'")

        except Exception as exc:
            log(f"ERROR: failed to process raw packet: {exc}")

    client = mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION2)
    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.on_message = on_message

    log("bridge started")
    log(f"connecting to local Mosquitto broker {BROKER}:{PORT}")
    client.connect(BROKER, PORT, keepalive=60)
    client.loop_forever()


if __name__ == "__main__":
    main()
