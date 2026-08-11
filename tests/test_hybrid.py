import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import unittest
from centralhub.hybrid.crypto import hybrid_encrypt, hybrid_decrypt, CryptoError
from centralhub.hybrid.message import HybridEnvelope
from centralhub.hybrid.replay import ReplayWindow

class TestHybridCrypto(unittest.TestCase):
    def test_roundtrip(self):
        env = hybrid_encrypt(device="dev1", topic="t", seq=1, plaintext=b"hello", content_type="text/plain", ts=1700000000)
        self.assertEqual(hybrid_decrypt(env), b"hello")

    def test_tamper_payload_fails(self):
        env = hybrid_encrypt(device="dev1", topic="t", seq=1, plaintext=b"hello", ts=1700000000)
        tampered = HybridEnvelope(**{**env.__dict__, "payload_ct": bytes([env.payload_ct[0]^1]) + env.payload_ct[1:]})
        with self.assertRaises(CryptoError):
            hybrid_decrypt(tampered)

    def test_tamper_keywrap_fails(self):
        env = hybrid_encrypt(device="dev1", topic="t", seq=1, plaintext=b"hello", ts=1700000000)
        tampered = HybridEnvelope(**{**env.__dict__, "keywrap_ct": bytes([env.keywrap_ct[0]^1]) + env.keywrap_ct[1:]})
        with self.assertRaises(CryptoError):
            hybrid_decrypt(tampered)

    def test_replay_blocked(self):
        rw = ReplayWindow(window_size=64)
        self.assertTrue(rw.check_and_update(10))
        self.assertFalse(rw.check_and_update(10))
        self.assertTrue(rw.check_and_update(11))
        self.assertTrue(rw.check_and_update(9))
        self.assertFalse(rw.check_and_update(9))

if __name__ == "__main__":
    unittest.main()
