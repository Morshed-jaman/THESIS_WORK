# -*- coding: utf-8 -*-
"""
Pre-thesis: Hybrid ASCON + ChaCha20-Poly1305 for MQTT E2E security (Perfect Package)

Design:
- ASCON-128 AEAD wraps a fresh session key (small data)
- ChaCha20-Poly1305 encrypts bulk MQTT payload
- Associated Data (AD) binds device_id, topic, seq, timestamp, content_type
- Replay defense: receiver tracks last seq per device_id

Dependencies:
  pip install paho-mqtt pycryptodome matplotlib

Run (requires Mosquitto running locally on 1883):
  python prethesis_hybrid_mqtt.py subscriber --broker 127.0.0.1 --topic sensors/heart --device dev1
  python prethesis_hybrid_mqtt.py publisher --broker 127.0.0.1 --topic sensors/heart --device dev1 --msg "HR=78"

Security tests:
  python prethesis_hybrid_mqtt.py attack

Bench (prints JSON):
  python prethesis_hybrid_mqtt.py bench

Bench to CSV + graphs:
  python prethesis_hybrid_mqtt.py bench_full

Compare (Hybrid vs ASCON vs ChaCha vs AES-GCM) -> CSV:
  python prethesis_hybrid_mqtt.py compare

Crypto choice rationale:
  python prethesis_hybrid_mqtt.py crypto_why
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Dict, Tuple, Any, List

from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Cipher import AES

import paho.mqtt.client as mqtt
import matplotlib.pyplot as plt

IV = 0x80400c0600000000
ROUNDS_A = 12
ROUNDS_B = 8
RATE = 8  # bytes

def rotate_right(x: int, n: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    return ((x >> n) | (x << (64 - n))) & 0xFFFFFFFFFFFFFFFF

def ascon_permutation(state: List[int], rounds: int) -> List[int]:
    for rnd in range(12 - rounds, 12):
        state[2] ^= 0x0F - rnd

        x0, x1, x2, x3, x4 = state
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1

        t0 = (~x0) & x1
        t1 = (~x1) & x2
        t2 = (~x2) & x3
        t3 = (~x3) & x4
        t4 = (~x4) & x0

        x0 ^= t1
        x1 ^= t2
        x2 ^= t3
        x3 ^= t4
        x4 ^= t0

        x1 ^= x0
        x0 ^= x4
        x3 ^= x2
        x2 = (~x2) & 0xFFFFFFFFFFFFFFFF

        state = [x0 & 0xFFFFFFFFFFFFFFFF,
                 x1 & 0xFFFFFFFFFFFFFFFF,
                 x2 & 0xFFFFFFFFFFFFFFFF,
                 x3 & 0xFFFFFFFFFFFFFFFF,
                 x4 & 0xFFFFFFFFFFFFFFFF]

        state[0] ^= rotate_right(state[0], 19) ^ rotate_right(state[0], 28)
        state[1] ^= rotate_right(state[1], 61) ^ rotate_right(state[1], 39)
        state[2] ^= rotate_right(state[2], 1)  ^ rotate_right(state[2], 6)
        state[3] ^= rotate_right(state[3], 10) ^ rotate_right(state[3], 17)
        state[4] ^= rotate_right(state[4], 7)  ^ rotate_right(state[4], 41)
    return state

def bytes_to_u64(b: bytes) -> int:
    return int.from_bytes(b, "big")

def u64_to_bytes(x: int) -> bytes:
    return (x & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")

def make_padded_rate(tail: bytes) -> bytes:
    if len(tail) >= RATE:
        raise ValueError("make_padded_rate expects < RATE bytes")
    buf = bytearray(RATE)
    n = len(tail)
    buf[:n] = tail
    buf[n] = 0x80
    buf[-1] ^= 0x01
    return bytes(buf)

def _ascon_init(key: bytes, nonce: bytes) -> List[int]:
    if len(key) != 16 or len(nonce) != 16:
        raise ValueError("ASCON-128 key and nonce must be 16 bytes each")
    k0 = bytes_to_u64(key[:8])
    k1 = bytes_to_u64(key[8:])
    n0 = bytes_to_u64(nonce[:8])
    n1 = bytes_to_u64(nonce[8:])
    state = [IV ^ (len(key) * 8), k0, k1, n0, n1]
    state = ascon_permutation(state, ROUNDS_A)
    state[3] ^= k0
    state[4] ^= k1
    return state

def _ascon_absorb_ad(state: List[int], ad: bytes) -> List[int]:
    ad = ad or b""
    while len(ad) >= RATE:
        block, ad = ad[:RATE], ad[RATE:]
        state[0] ^= bytes_to_u64(block)
        state = ascon_permutation(state, ROUNDS_B)
    if len(ad) > 0:
        state[0] ^= bytes_to_u64(make_padded_rate(ad))
        state = ascon_permutation(state, ROUNDS_B)
    state[4] ^= 1
    return state

def _ascon_finalize(state: List[int], key: bytes) -> bytes:
    k0 = bytes_to_u64(key[:8])
    k1 = bytes_to_u64(key[8:])
    state[1] ^= k0
    state[2] ^= k1
    state = ascon_permutation(state, ROUNDS_A)
    state[3] ^= k0
    state[4] ^= k1
    return (u64_to_bytes(state[3]) + u64_to_bytes(state[4]))[:16]

def ascon128_encrypt(key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> Tuple[bytes, bytes]:
    state = _ascon_init(key, nonce)
    state = _ascon_absorb_ad(state, ad)
    pt = pt or b""
    out = bytearray()

    while len(pt) >= RATE:
        block, pt = pt[:RATE], pt[RATE:]
        c_word = state[0] ^ bytes_to_u64(block)
        out += u64_to_bytes(c_word)
        state[0] = c_word
        state = ascon_permutation(state, ROUNDS_B)

    if len(pt) > 0:
        padded = make_padded_rate(pt)
        s0_x = state[0] ^ bytes_to_u64(padded)
        out += u64_to_bytes(s0_x)[:len(pt)]
        state[0] ^= bytes_to_u64(padded)

    tag = _ascon_finalize(state, key)
    return bytes(out), tag

def ascon128_decrypt(key: bytes, nonce: bytes, ad: bytes, ct: bytes, tag: bytes) -> bytes:
    if len(tag) != 16:
        raise ValueError("ASCON tag must be 16 bytes")
    state = _ascon_init(key, nonce)
    state = _ascon_absorb_ad(state, ad)
    ct = ct or b""
    out = bytearray()

    while len(ct) >= RATE:
        cblock, ct = ct[:RATE], ct[RATE:]
        c_word = bytes_to_u64(cblock)
        p_word = state[0] ^ c_word
        out += u64_to_bytes(p_word)
        state[0] = c_word
        state = ascon_permutation(state, ROUNDS_B)

    if len(ct) > 0:
        partial = ct
        s0_bytes = u64_to_bytes(state[0])
        p_part = bytes([s0_bytes[i] ^ partial[i] for i in range(len(partial))])
        out += p_part
        state[0] ^= bytes_to_u64(make_padded_rate(p_part))

    calc_tag = _ascon_finalize(state, key)
    if not hmac.compare_digest(calc_tag, tag):
        raise ValueError("ASCON authentication failed")
    return bytes(out)

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

@dataclass
class HybridEnvelope:
    v: int
    device_id: str
    topic: str
    seq: int
    ts: int
    content_type: str
    nonce_ascon: bytes
    nonce_chacha: bytes
    keywrap_ct: bytes
    keywrap_tag: bytes
    payload_ct: bytes
    payload_tag: bytes

    def to_json(self) -> str:
        obj = {
            "v": self.v,
            "device_id": self.device_id,
            "topic": self.topic,
            "seq": self.seq,
            "ts": self.ts,
            "content_type": self.content_type,
            "nonce_ascon": b64e(self.nonce_ascon),
            "nonce_chacha": b64e(self.nonce_chacha),
            "keywrap_ct": b64e(self.keywrap_ct),
            "keywrap_tag": b64e(self.keywrap_tag),
            "payload_ct": b64e(self.payload_ct),
            "payload_tag": b64e(self.payload_tag),
        }
        return json.dumps(obj, separators=(",", ":"))

    @staticmethod
    def from_json(s: str) -> "HybridEnvelope":
        obj = json.loads(s)
        return HybridEnvelope(
            v=int(obj["v"]),
            device_id=str(obj["device_id"]),
            topic=str(obj["topic"]),
            seq=int(obj["seq"]),
            ts=int(obj["ts"]),
            content_type=str(obj["content_type"]),
            nonce_ascon=b64d(obj["nonce_ascon"]),
            nonce_chacha=b64d(obj["nonce_chacha"]),
            keywrap_ct=b64d(obj["keywrap_ct"]),
            keywrap_tag=b64d(obj["keywrap_tag"]),
            payload_ct=b64d(obj["payload_ct"]),
            payload_tag=b64d(obj["payload_tag"]),
        )

def build_ad(device_id: str, topic: str, seq: int, ts: int, content_type: str) -> bytes:
    return (
        device_id.encode() + b"|"
        + topic.encode() + b"|"
        + str(seq).encode() + b"|"
        + str(ts).encode() + b"|"
        + content_type.encode()
    )

class GatewayKDC:
    def __init__(self, k_device_map: Dict[str, bytes]):
        self.k_device_map = k_device_map
        self.topic_keys: Dict[str, bytes] = {}

    def get_or_rotate_topic_key(self, topic: str, rotate: bool = False) -> bytes:
        if rotate or topic not in self.topic_keys:
            self.topic_keys[topic] = os.urandom(32)
        return self.topic_keys[topic]

    def wrap_topic_key_for_device(self, device_id: str, topic: str, ad: bytes) -> Tuple[bytes, bytes, bytes]:
        if device_id not in self.k_device_map:
            raise KeyError(f"Unknown device_id: {device_id}")
        k_dev = self.k_device_map[device_id]
        k_sess = self.get_or_rotate_topic_key(topic)

        nonce_ascon = os.urandom(16)
        keywrap_ct, keywrap_tag = ascon128_encrypt(k_dev, nonce_ascon, ad, k_sess)
        return nonce_ascon, keywrap_ct, keywrap_tag

    def unwrap_topic_key_for_device(self, device_id: str, nonce_ascon: bytes, ad: bytes,
                                    keywrap_ct: bytes, keywrap_tag: bytes) -> bytes:
        k_dev = self.k_device_map[device_id]
        return ascon128_decrypt(k_dev, nonce_ascon, ad, keywrap_ct, keywrap_tag)

class ReplayWindow:
    def __init__(self):
        self.last_seq: Dict[str, int] = {}

    def check_and_update(self, device_id: str, seq: int) -> bool:
        last = self.last_seq.get(device_id, -1)
        if seq <= last:
            return False
        self.last_seq[device_id] = seq
        return True

def hybrid_encrypt_publish(kdc: GatewayKDC, device_id: str, topic: str,
                          seq: int, payload: bytes,
                          content_type: str = "text/plain") -> str:
    ts = int(time.time())
    ad = build_ad(device_id, topic, seq, ts, content_type)
    nonce_ascon, keywrap_ct, keywrap_tag = kdc.wrap_topic_key_for_device(device_id, topic, ad)
    k_sess = kdc.unwrap_topic_key_for_device(device_id, nonce_ascon, ad, keywrap_ct, keywrap_tag)

    nonce_chacha = os.urandom(12)
    cipher = ChaCha20_Poly1305.new(key=k_sess, nonce=nonce_chacha)
    cipher.update(ad)
    payload_ct, payload_tag = cipher.encrypt_and_digest(payload)

    env = HybridEnvelope(
        v=1, device_id=device_id, topic=topic, seq=seq, ts=ts, content_type=content_type,
        nonce_ascon=nonce_ascon, nonce_chacha=nonce_chacha,
        keywrap_ct=keywrap_ct, keywrap_tag=keywrap_tag,
        payload_ct=payload_ct, payload_tag=payload_tag,
    )
    return env.to_json()

def hybrid_decrypt_receive(kdc: GatewayKDC, replay: ReplayWindow, env_json: str) -> bytes:
    env = HybridEnvelope.from_json(env_json)
    if not replay.check_and_update(env.device_id, env.seq):
        raise ValueError(f"Replay detected for {env.device_id}, seq={env.seq}")
    ad = build_ad(env.device_id, env.topic, env.seq, env.ts, env.content_type)
    k_sess = kdc.unwrap_topic_key_for_device(env.device_id, env.nonce_ascon, ad, env.keywrap_ct, env.keywrap_tag)

    cipher = ChaCha20_Poly1305.new(key=k_sess, nonce=env.nonce_chacha)
    cipher.update(ad)
    return cipher.decrypt_and_verify(env.payload_ct, env.payload_tag)

def mqtt_publish(broker: str, topic: str, payload: str, port: int = 1883) -> None:
    c = mqtt.Client()
    c.connect(broker, port, keepalive=60)
    c.publish(topic, payload.encode("utf-8"), qos=1)
    c.disconnect()

def mqtt_subscribe(broker: str, topic: str, on_msg, port: int = 1883) -> None:
    c = mqtt.Client()
    def _on_message(client, userdata, msg):
        on_msg(msg.topic, msg.payload)
    c.on_message = _on_message
    c.connect(broker, port, keepalive=60)
    c.subscribe(topic, qos=1)
    c.loop_forever()

def bench_once(kdc: GatewayKDC, device_id: str, topic: str, size: int) -> Dict[str, Any]:
    payload = os.urandom(size)
    seq = 1
    t0 = time.perf_counter_ns()
    env_json = hybrid_encrypt_publish(kdc, device_id, topic, seq, payload, "application/octet-stream")
    t1 = time.perf_counter_ns()
    replay = ReplayWindow()
    t2 = time.perf_counter_ns()
    out = hybrid_decrypt_receive(kdc, replay, env_json)
    t3 = time.perf_counter_ns()
    assert out == payload
    return {
        "size": size,
        "enc_ms": (t1 - t0) / 1e6,
        "dec_ms": (t3 - t2) / 1e6,
        "overhead_bytes": len(env_json.encode("utf-8")) - size,
    }

def run_bench() -> None:
    kdc = demo_kdc()
    sizes = [256, 1024, 4096, 16384, 65536, 262144]
    rows = [bench_once(kdc, "dev1", "sensors/heart", s) for s in sizes]
    print(json.dumps(rows, indent=2))

def run_bench_full() -> None:
    kdc = demo_kdc()
    sizes = [256, 1024, 4096, 16384, 65536, 262144]
    rows = [bench_once(kdc, "dev1", "sensors/heart", s) for s in sizes]

    with open("bench_results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["size", "enc_ms", "dec_ms", "overhead_bytes"])
        w.writeheader()
        w.writerows(rows)
    print("✓ bench_results.csv generated")

    xs = [r["size"] for r in rows]
    enc = [r["enc_ms"] for r in rows]
    dec = [r["dec_ms"] for r in rows]
    ovh = [r["overhead_bytes"] for r in rows]
    ovhp = [(r["overhead_bytes"] / r["size"]) * 100.0 for r in rows]

    plt.figure()
    plt.plot(xs, enc, marker="o", label="Encryption (ms)")
    plt.plot(xs, dec, marker="o", label="Decryption (ms)")
    plt.xscale("log")
    plt.xlabel("Payload size (bytes, log scale)")
    plt.ylabel("Time (ms)")
    plt.title("Hybrid ASCON+ChaCha: Time vs Payload Size")
    plt.legend()
    plt.savefig("time_vs_payload.png", dpi=200, bbox_inches="tight")
    plt.close()

    plt.figure()
    plt.plot(xs, ovh, marker="o")
    plt.xscale("log")
    plt.xlabel("Payload size (bytes, log scale)")
    plt.ylabel("Overhead (bytes)")
    plt.title("Hybrid Envelope Overhead vs Payload Size")
    plt.savefig("overhead_vs_payload.png", dpi=200, bbox_inches="tight")
    plt.close()

    plt.figure()
    plt.plot(xs, ovhp, marker="o")
    plt.xscale("log")
    plt.xlabel("Payload size (bytes, log scale)")
    plt.ylabel("Overhead (% of payload)")
    plt.title("Overhead Percentage vs Payload Size")
    plt.savefig("overhead_percent_vs_payload.png", dpi=200, bbox_inches="tight")
    plt.close()

    print("✓ Graphs generated")

def run_attack_tests() -> None:
    kdc = demo_kdc()
    replay = ReplayWindow()
    env1 = hybrid_encrypt_publish(kdc, "dev1", "sensors/heart", 1, b"HR=78", "text/plain")
    pt1 = hybrid_decrypt_receive(kdc, replay, env1)
    print("OK legit:", pt1)
    try:
        _ = hybrid_decrypt_receive(kdc, replay, env1)
        print("ERROR: replay not detected")
    except Exception as e:
        print("OK replay blocked:", str(e))
    env_obj = json.loads(env1)
    ct = b64d(env_obj["payload_ct"])
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    env_obj["payload_ct"] = b64e(bytes(tampered))
    env_t = json.dumps(env_obj, separators=(",", ":"))
    replay2 = ReplayWindow()
    try:
        _ = hybrid_decrypt_receive(kdc, replay2, env_t)
        print("ERROR: tamper not detected")
    except Exception as e:
        print("OK tamper blocked:", str(e))
    env_obj2 = json.loads(env1)
    env_obj2["topic"] = "sensors/other"
    env_wrong_topic = json.dumps(env_obj2, separators=(",", ":"))
    replay3 = ReplayWindow()
    try:
        _ = hybrid_decrypt_receive(kdc, replay3, env_wrong_topic)
        print("ERROR: topic swap not detected")
    except Exception as e:
        print("OK topic swap blocked:", str(e))

def chacha_aead_encrypt(key32: bytes, nonce12: bytes, ad: bytes, pt: bytes):
    c = ChaCha20_Poly1305.new(key=key32, nonce=nonce12)
    c.update(ad)
    return c.encrypt_and_digest(pt)

def chacha_aead_decrypt(key32: bytes, nonce12: bytes, ad: bytes, ct: bytes, tag: bytes):
    c = ChaCha20_Poly1305.new(key=key32, nonce=nonce12)
    c.update(ad)
    return c.decrypt_and_verify(ct, tag)

def aesgcm_encrypt(key32: bytes, nonce12: bytes, ad: bytes, pt: bytes):
    c = AES.new(key32, AES.MODE_GCM, nonce=nonce12, mac_len=16)
    c.update(ad)
    return c.encrypt_and_digest(pt)

def aesgcm_decrypt(key32: bytes, nonce12: bytes, ad: bytes, ct: bytes, tag: bytes):
    c = AES.new(key32, AES.MODE_GCM, nonce=nonce12, mac_len=16)
    c.update(ad)
    return c.decrypt_and_verify(ct, tag)

def compare_bench_once(size: int) -> List[Dict[str, Any]]:
    payload = os.urandom(size)
    device_id, topic, seq = "dev1", "sensors/heart", 1
    ts = int(time.time())
    ad = build_ad(device_id, topic, seq, ts, "application/octet-stream")
    k_ascon = bytes.fromhex("00112233445566778899aabbccddeeff")
    k_32 = hashlib.sha256(b"demo-key").digest()
    results: List[Dict[str, Any]] = []

    kdc = demo_kdc()
    t0 = time.perf_counter_ns()
    env = hybrid_encrypt_publish(kdc, device_id, topic, seq, payload, "application/octet-stream")
    t1 = time.perf_counter_ns()
    replay = ReplayWindow()
    t2 = time.perf_counter_ns()
    out = hybrid_decrypt_receive(kdc, replay, env)
    t3 = time.perf_counter_ns()
    assert out == payload
    results.append({"scheme":"HYBRID_ASCON+CHACHA","size":size,"enc_ms":(t1-t0)/1e6,"dec_ms":(t3-t2)/1e6,"overhead_bytes":len(env.encode("utf-8"))-size})

    nonce = os.urandom(12)
    t0 = time.perf_counter_ns()
    ct, tag = chacha_aead_encrypt(k_32, nonce, ad, payload)
    t1 = time.perf_counter_ns()
    t2 = time.perf_counter_ns()
    out = chacha_aead_decrypt(k_32, nonce, ad, ct, tag)
    t3 = time.perf_counter_ns()
    assert out == payload
    results.append({"scheme":"CHACHA20_POLY1305","size":size,"enc_ms":(t1-t0)/1e6,"dec_ms":(t3-t2)/1e6,"overhead_bytes":28})

    nonce = os.urandom(12)
    t0 = time.perf_counter_ns()
    ct, tag = aesgcm_encrypt(k_32, nonce, ad, payload)
    t1 = time.perf_counter_ns()
    t2 = time.perf_counter_ns()
    out = aesgcm_decrypt(k_32, nonce, ad, ct, tag)
    t3 = time.perf_counter_ns()
    assert out == payload
    results.append({"scheme":"AES_256_GCM","size":size,"enc_ms":(t1-t0)/1e6,"dec_ms":(t3-t2)/1e6,"overhead_bytes":28})

    nonce16 = os.urandom(16)
    t0 = time.perf_counter_ns()
    ct, tag = ascon128_encrypt(k_ascon, nonce16, ad, payload)
    t1 = time.perf_counter_ns()
    t2 = time.perf_counter_ns()
    out = ascon128_decrypt(k_ascon, nonce16, ad, ct, tag)
    t3 = time.perf_counter_ns()
    assert out == payload
    results.append({"scheme":"ASCON_128_AEAD","size":size,"enc_ms":(t1-t0)/1e6,"dec_ms":(t3-t2)/1e6,"overhead_bytes":32})

    return results

def run_compare_bench_csv() -> None:
    sizes = [256, 1024, 4096, 16384, 65536, 262144]
    rows: List[Dict[str, Any]] = []
    for s in sizes:
        rows.extend(compare_bench_once(s))
    with open("compare_results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["scheme","size","enc_ms","dec_ms","overhead_bytes"])
        w.writeheader()
        w.writerows(rows)
    print("✓ compare_results.csv generated")

def print_crypto_choice():
    print("\nCRYPTOGRAPHIC DESIGN RATIONALE\n")
    print("ASCON-128 AEAD: NIST LWC standard (2023); efficient for constrained devices; AEAD.")
    print("ChaCha20-Poly1305: fast software AEAD; good without AES hardware; widely deployed.")
    print("Hybrid: separation of responsibilities (ASCON for small key/control, ChaCha for bulk).\n")

def demo_kdc() -> GatewayKDC:
    k_device_map = {
        "dev1": bytes.fromhex("00112233445566778899aabbccddeeff"),
        "dev2": bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"),
    }
    return GatewayKDC(k_device_map)

def main():
    import argparse
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("publisher")
    sp.add_argument("--broker", default="127.0.0.1")
    sp.add_argument("--topic", required=True)
    sp.add_argument("--device", required=True)
    sp.add_argument("--msg", required=True)

    ss = sub.add_parser("subscriber")
    ss.add_argument("--broker", default="127.0.0.1")
    ss.add_argument("--topic", required=True)
    ss.add_argument("--device", required=True)

    sub.add_parser("bench")
    sub.add_parser("bench_full")
    sub.add_parser("compare")
    sub.add_parser("attack")
    sub.add_parser("crypto_why")

    args = p.parse_args()
    kdc = demo_kdc()

    if args.cmd == "publisher":
        seq = int(time.time())
        env = hybrid_encrypt_publish(kdc, args.device, args.topic, seq, args.msg.encode("utf-8"), "text/plain")
        mqtt_publish(args.broker, args.topic, env)
        print("Published E2E envelope:", env[:120] + "...")

    elif args.cmd == "subscriber":
        replay = ReplayWindow()
        def on_msg(topic, payload_bytes):
            try:
                env_json = payload_bytes.decode("utf-8", errors="strict")
                pt = hybrid_decrypt_receive(kdc, replay, env_json)
                print(f"[{topic}] decrypted:", pt.decode("utf-8", errors="replace"))
            except Exception as e:
                print(f"[{topic}] BLOCKED:", str(e))
        mqtt_subscribe(args.broker, args.topic, on_msg)

    elif args.cmd == "bench":
        run_bench()
    elif args.cmd == "bench_full":
        run_bench_full()
    elif args.cmd == "compare":
        run_compare_bench_csv()
    elif args.cmd == "attack":
        run_attack_tests()
    elif args.cmd == "crypto_why":
        print_crypto_choice()

if __name__ == "__main__":
    main()
