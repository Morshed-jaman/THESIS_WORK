from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from statistics import mean
from typing import List

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import paho.mqtt.client as mqtt

from centralhub.framework.secure import SecureFramework

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--topic", default="centralhub/scale")
    ap.add_argument("--devices", type=int, default=20)
    ap.add_argument("--messages_per_device", type=int, default=20)
    ap.add_argument("--payload_bytes", type=int, default=128)
    args = ap.parse_args()

    fw = SecureFramework()
    topic = args.topic
    payload = b"x" * args.payload_bytes

    timings: List[float] = []
    lock = threading.Lock()

    def worker(i: int):
        client = mqtt.Client()
        client.connect(args.broker, args.port, keepalive=60)
        dev = f"dev{i:03d}"
        for j in range(args.messages_per_device):
            seq = j + 1
            t0 = time.perf_counter()
            msg = fw.encrypt(real_device_id=dev, topic=topic, plaintext=payload, seq=seq)
            client.publish(topic, msg)
            t1 = time.perf_counter()
            with lock:
                timings.append(t1 - t0)
        client.disconnect()

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(1, args.devices + 1)]
    t_start = time.perf_counter()
    for th in threads: th.start()
    for th in threads: th.join()
    t_end = time.perf_counter()

    total_msgs = args.devices * args.messages_per_device
    print(f"✓ Published {total_msgs} encrypted messages")
    print(f"Total time: {t_end - t_start:.3f}s")
    if timings:
        print(f"Mean encrypt+publish call time: {mean(timings)*1000:.3f} ms")

if __name__ == "__main__":
    main()
