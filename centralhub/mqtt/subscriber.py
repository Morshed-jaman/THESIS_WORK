from __future__ import annotations

import argparse
import paho.mqtt.client as mqtt

from centralhub.framework.secure import SecureFramework
from centralhub.framework.identity import pseudonymize

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--topic", required=True)
    ap.add_argument("--device", default="", help="Optional real device id (for friendly printing only).")
    args = ap.parse_args()

    fw = SecureFramework()
    expected_token = (
        pseudonymize("dev:" + args.device, fw.keys.identity_key) if args.device else ""
    )

    def on_message(client, userdata, msg):
        try:
            dev_token, seq, pt = fw.decrypt_and_validate(msg.payload, expected_topic=args.topic)
            label = args.device if (expected_token and dev_token == expected_token) else dev_token
            try:
                text = pt.decode("utf-8")
            except Exception:
                text = repr(pt)
            print(f"OK {label}@{msg.topic} seq={seq}: {text}")
        except Exception as e:
            # Keep output short for thesis screenshots.
            if expected_token and str(e).startswith("REPLAY/OLD"):
                # replace token with friendly id for readability
                print(str(e).replace(expected_token, args.device))
            else:
                print(str(e))

    client = mqtt.Client()
    client.on_message = on_message
    client.connect(args.broker, args.port, keepalive=60)
    client.subscribe(args.topic)
    print("✓ subscribed, waiting…")
    client.loop_forever()

if __name__ == "__main__":
    main()
