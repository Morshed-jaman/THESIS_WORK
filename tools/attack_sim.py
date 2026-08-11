from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from centralhub.framework.secure import SecureFramework

def tamper_bytes(b: bytes) -> bytes:
    if not b:
        return b
    ba = bytearray(b)
    ba[len(ba)//2] ^= 0x01
    return bytes(ba)

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="evaluation")
    ap.add_argument("--topic", default="centralhub/test")
    args = ap.parse_args()

    out_dir = Path(args.out)
    csv_dir = out_dir / "csv"
    csv_dir.mkdir(parents=True, exist_ok=True)

    fw = SecureFramework()
    topic = args.topic

    rows = []
    base = fw.encrypt(real_device_id="dev1", topic=topic, plaintext=b"ecg=72bpm", seq=1, content_type="text/plain", patient_id="p1", critical=True)

    # 1) Valid
    try:
        fw.decrypt_and_validate(base, expected_topic=topic)
        rows.append(("valid_message", "PASS"))
    except Exception as e:
        rows.append(("valid_message", f"FAIL:{e}"))

    # 2) Replay
    try:
        fw.decrypt_and_validate(base, expected_topic=topic)
        rows.append(("replay_attack", "FAIL (accepted)"))
    except Exception as e:
        rows.append(("replay_attack", "PASS (rejected)"))

    # 3) Payload tamper
    env = json.loads(base.decode())
    if env["mode"] == "HYBRID":
        env["payload_ct"] = env["payload_ct"][:-2] + ("AA" if env["payload_ct"][-2:] != "AA" else "AB")
    else:
        env["ciphertext"] = env["ciphertext"][:-2] + ("AA" if env["ciphertext"][-2:] != "AA" else "AB")
    tampered = json.dumps(env).encode()
    try:
        fw.decrypt_and_validate(tampered, expected_topic=topic)
        rows.append(("tamper_ciphertext", "FAIL (accepted)"))
    except Exception:
        rows.append(("tamper_ciphertext", "PASS (rejected)"))

    # 4) Wrong topic injection
    env2 = json.loads(base.decode())
    env2["topic"] = "other/topic"
    wrong_topic = json.dumps(env2).encode()
    try:
        fw.decrypt_and_validate(wrong_topic, expected_topic=topic)
        rows.append(("cross_topic_injection", "FAIL (accepted)"))
    except Exception:
        rows.append(("cross_topic_injection", "PASS (rejected)"))

    out_csv = csv_dir / "attack_results.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["attack_case", "result"])
        w.writerows(rows)

    print(f"attack_results.csv generated at {out_csv}")

if __name__ == "__main__":
    main()
