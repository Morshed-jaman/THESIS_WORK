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
