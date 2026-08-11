"""Regenerate deterministic vectors shared by the ESP32 boot self-test."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from Crypto.Cipher import ChaCha20_Poly1305

from centralhub.ascon import ascon128_encrypt
from centralhub.framework.identity import pseudonymize
from centralhub.framework.key_mgmt import DEFAULT_IDENTITY_KEY, DEFAULT_MASTER_KEY


AD = b"v=2|mode=HYBRID|dev=TESTDEV|topic=iomt/sensor/secure|seq=1|ts=1700000000|ct=application/json|kid=1|pat=TESTPAT|crit=1"
PLAINTEXT = bytes(range(32))
ASCON_NONCE = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
CHACHA_KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
CHACHA_NONCE = bytes.fromhex("0102030405060708090a0b0c")
CHACHA_AAD = b"prism-aad-test"
CHACHA_PLAINTEXT = b"hello-chacha-poly1305"

EXPECTED_ASCON_CT = bytes.fromhex("20b62745f554806dfb72350bfbea3c4f03a3faa31954b59459d025e2c0ecbde8")
EXPECTED_ASCON_TAG = bytes.fromhex("cfd23cd3474460b9b5bf92d5249e5f44")
EXPECTED_CHACHA_CT = bytes.fromhex("5548499f83622fc84853a7e3106cae75fdc7ae508a")
EXPECTED_CHACHA_TAG = bytes.fromhex("20b2b22a0865709e9ba4da21e4c78276")
EXPECTED_DEVICE_TOKEN = "g0pKLBwj8gaLEp7F9pgTwA"
EXPECTED_PATIENT_TOKEN = "qQjVd684Yk6qfjv4N8RQFg"


def main() -> int:
    ascon_ct, ascon_tag = ascon128_encrypt(DEFAULT_MASTER_KEY, ASCON_NONCE, AD, PLAINTEXT)
    chacha = ChaCha20_Poly1305.new(key=CHACHA_KEY, nonce=CHACHA_NONCE)
    chacha.update(CHACHA_AAD)
    chacha_ct, chacha_tag = chacha.encrypt_and_digest(CHACHA_PLAINTEXT)
    device_token = pseudonymize("dev:esp32_medical_node_01", DEFAULT_IDENTITY_KEY)
    patient_token = pseudonymize("pat:patient_demo_01", DEFAULT_IDENTITY_KEY)

    print(f"ASCON_CT={ascon_ct.hex()}")
    print(f"ASCON_TAG={ascon_tag.hex()}")
    print(f"CHACHA_CT={chacha_ct.hex()}")
    print(f"CHACHA_TAG={chacha_tag.hex()}")
    print(f"DEV_PSEUDONYM={device_token}")
    print(f"PAT_PSEUDONYM={patient_token}")

    checks = {
        "ASCON ciphertext": ascon_ct == EXPECTED_ASCON_CT,
        "ASCON tag": ascon_tag == EXPECTED_ASCON_TAG,
        "ChaCha20-Poly1305 ciphertext": chacha_ct == EXPECTED_CHACHA_CT,
        "ChaCha20-Poly1305 tag": chacha_tag == EXPECTED_CHACHA_TAG,
        "device pseudonym": device_token == EXPECTED_DEVICE_TOKEN,
        "patient pseudonym": patient_token == EXPECTED_PATIENT_TOKEN,
    }
    failed = [name for name, passed in checks.items() if not passed]
    if failed:
        print("FAIL: " + ", ".join(failed))
        return 1
    print("PASS: ESP32/host known-answer vectors match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
