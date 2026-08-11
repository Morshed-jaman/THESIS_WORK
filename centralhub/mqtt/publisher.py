from __future__ import annotations

import argparse
import paho.mqtt.client as mqtt

from centralhub.framework.secure import SecureFramework

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--topic", required=True)
    ap.add_argument("--device", required=True, help="Real device identifier (will be pseudonymized).")
    ap.add_argument("--patient", default="", help="Optional patient identifier (pseudonymized).")
    ap.add_argument("--message", required=True)
    ap.add_argument("--seq", type=int, default=1)
    ap.add_argument("--critical", action="store_true", help="Mark as medical-critical alert (forces HYBRID mode).")
    args = ap.parse_args()

    fw = SecureFramework()

    payload = fw.encrypt(
        real_device_id=args.device,
        topic=args.topic,
        plaintext=args.message.encode("utf-8"),
        seq=args.seq,
        content_type="text/plain",
        patient_id=args.patient,
        critical=args.critical,
    )

    client = mqtt.Client()
    client.connect(args.broker, args.port, keepalive=60)
    client.publish(args.topic, payload)
    client.disconnect()

    print("✓ published")

if __name__ == "__main__":
    main()
