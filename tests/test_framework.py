import unittest

from centralhub.framework.secure import SecureFramework
from centralhub.framework.policy import SecurityPolicy

class TestFramework(unittest.TestCase):
    def test_policy_switch(self):
        fw = SecureFramework(policy=SecurityPolicy(ascon_only_max_payload=10))
        p_small = fw.encrypt(real_device_id="devA", topic="t", plaintext=b"12345", seq=1, content_type="text/plain")
        self.assertIn(b"ASCON_ONLY", p_small)
        p_big = fw.encrypt(real_device_id="devA", topic="t", plaintext=b"x"*50, seq=2, content_type="text/plain")
        self.assertIn(b"HYBRID", p_big)

    def test_replay_window(self):
        fw = SecureFramework()
        topic="t"
        p1 = fw.encrypt(real_device_id="devA", topic=topic, plaintext=b"hi", seq=1, content_type="text/plain")
        fw.decrypt_and_validate(p1, expected_topic=topic)
        # replay same seq
        with self.assertRaises(ValueError):
            fw.decrypt_and_validate(p1, expected_topic=topic)

    def test_identity_pseudonym_stable(self):
        fw = SecureFramework()
        a = fw.encrypt(real_device_id="devA", topic="t", plaintext=b"hi", seq=1)
        b = fw.encrypt(real_device_id="devA", topic="t", plaintext=b"hi", seq=2)
        self.assertIn(b'"dev"', a)
        # Token should be stable for same real id
        import json
        ea=json.loads(a.decode())
        eb=json.loads(b.decode())
        self.assertEqual(ea["dev"], eb["dev"])

if __name__ == "__main__":
    unittest.main()
