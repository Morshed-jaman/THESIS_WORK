import pytest

from centralhub.framework.access_control import AccessControlError, AccessController
from centralhub.framework.secure import SecureFramework


def _policy():
    return {
        "default_decision": "deny",
        "role_defaults": {
            "device": {"publish": [], "subscribe": []},
            "doctor": {"publish": [], "subscribe": []},
        },
        "actors": {
            "device-a": {"role": "device", "publish": ["hospital/patient/p001/#"]},
            "doctor-a": {"role": "doctor", "subscribe": ["hospital/patient/p001/#"]},
            "doctor-b": {"role": "doctor", "subscribe": ["hospital/patient/p002/#"]},
        },
    }


def test_access_control_allow_deny_publish_and_subscribe():
    fw = SecureFramework(access_controller=AccessController(policy=_policy()))
    topic = "hospital/patient/p001/ecg"

    payload = fw.encrypt(
        real_device_id="device-a",
        topic=topic,
        plaintext=b"hr=78",
        seq=1,
        patient_id="p001",
    )
    _, seq, plaintext = fw.decrypt_and_validate(payload, expected_topic=topic, subscriber_id="doctor-a")
    assert seq == 1
    assert plaintext == b"hr=78"

    with pytest.raises(AccessControlError):
        fw.encrypt(
            real_device_id="device-a",
            topic="hospital/patient/p002/ecg",
            plaintext=b"hr=90",
            seq=2,
            patient_id="p002",
        )

    second_payload = fw.encrypt(
        real_device_id="device-a",
        topic=topic,
        plaintext=b"hr=80",
        seq=3,
        patient_id="p001",
    )
    with pytest.raises(AccessControlError):
        fw.decrypt_and_validate(second_payload, expected_topic=topic, subscriber_id="doctor-b")

