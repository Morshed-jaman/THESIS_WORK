import json

import pytest

from centralhub.framework.key_lifecycle import KeyLifecycleError, KeyLifecycleManager
from centralhub.framework.secure import SecureFramework


def test_key_lifecycle_revoke_and_recover(tmp_path):
    state_path = tmp_path / "state" / "lifecycle.json"
    lifecycle = KeyLifecycleManager(state_path, allow_unknown=False)
    lifecycle.onboard_device("life-device", metadata={"ward": "icu"})
    fw = SecureFramework(lifecycle=lifecycle)
    topic = "life/device/vitals"

    payload_before_revoke = fw.encrypt(
        real_device_id="life-device",
        topic=topic,
        plaintext=b"spo2=98",
        seq=1,
        patient_id="p001",
    )

    lifecycle.revoke_device("life-device", reason="lost device")

    with pytest.raises(KeyLifecycleError):
        fw.encrypt(
            real_device_id="life-device",
            topic=topic,
            plaintext=b"spo2=97",
            seq=2,
            patient_id="p001",
        )

    with pytest.raises(KeyLifecycleError):
        fw.decrypt_and_validate(payload_before_revoke, expected_topic=topic)

    lifecycle.recover_device("life-device", metadata={"ward": "icu", "recovered": True})
    recovered_payload = fw.encrypt(
        real_device_id="life-device",
        topic=topic,
        plaintext=b"spo2=99",
        seq=3,
        patient_id="p001",
    )
    _, seq, plaintext = fw.decrypt_and_validate(recovered_payload, expected_topic=topic)
    assert seq == 3
    assert plaintext == b"spo2=99"

    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state["devices"]["life-device"]["status"] == "active"
    assert state["devices"]["life-device"]["generation"] >= 2

