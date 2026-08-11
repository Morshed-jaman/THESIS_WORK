from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, os.path.abspath(PROJECT_ROOT))

from centralhub.framework.secure import SecureFramework


DEFAULT_TOPIC = "medical/iomt/tls-vs-hybrid"
DEFAULT_DEVICE_ID = "vs_code_hybrid_medical_node_01"
DEFAULT_PATIENT_ID = "patient_tls_vs_hybrid_01"
DEFAULT_CONTENT_TYPE = "application/octet-stream"


class HybridPrototypeAdapter:
    """Adapter for the user's existing VS Code hybrid prototype.

    This file intentionally does not reimplement encryption, replay checks,
    pseudonymization, or AEAD verification. It connects comparison benchmarks
    directly to centralhub.framework.secure.SecureFramework, the existing
    prototype used by the MQTT publisher/subscriber and attack simulation.
    """

    def __init__(self) -> None:
        self.publisher = SecureFramework()
        self.subscriber = SecureFramework()

    def encrypt_for_publish(
        self,
        plaintext: bytes,
        *,
        seq: int,
        topic: str = DEFAULT_TOPIC,
        device_id: str = DEFAULT_DEVICE_ID,
        patient_id: str = DEFAULT_PATIENT_ID,
        content_type: str = DEFAULT_CONTENT_TYPE,
    ) -> bytes:
        return self.publisher.encrypt(
            real_device_id=device_id,
            topic=topic,
            plaintext=plaintext,
            seq=seq,
            content_type=content_type,
            patient_id=patient_id,
            critical=True,
        )

    def decrypt_from_publish(
        self,
        encrypted_payload: bytes,
        *,
        expected_topic: str = DEFAULT_TOPIC,
        subscriber_id: str = "",
    ) -> Tuple[str, int, bytes]:
        return self.subscriber.decrypt_and_validate(
            encrypted_payload,
            expected_topic=expected_topic,
            subscriber_id=subscriber_id,
        )


def new_hybrid_adapter() -> HybridPrototypeAdapter:
    return HybridPrototypeAdapter()
