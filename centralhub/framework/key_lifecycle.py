from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict

from .identity import pseudonymize
from .key_mgmt import DEFAULT_IDENTITY_KEY


class KeyLifecycleError(PermissionError):
    """Raised when a device is not active in the lifecycle registry."""


class KeyLifecycleManager:
    """Prototype JSON-backed lifecycle registry for device/session state.

    This complements the existing session rotation logic in key_mgmt.py. It does
    not replace ASCON key wrapping or ChaCha payload encryption; it only models
    operational events such as onboarding, renewal, revocation, and recovery.
    """

    def __init__(
        self,
        state_path: str | Path = "evaluation/state/key_lifecycle_state.json",
        *,
        identity_key: bytes | None = None,
        allow_unknown: bool = True,
    ) -> None:
        self.state_path = Path(state_path)
        self.identity_key = identity_key or DEFAULT_IDENTITY_KEY
        self.allow_unknown = allow_unknown
        self.state: Dict[str, Any] = {"version": 1, "devices": {}}
        self._load()

    def bind_identity_key(self, identity_key: bytes) -> None:
        self.identity_key = identity_key

    def _load(self) -> None:
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_text(encoding="utf-8"))

    def _save(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(self.state, indent=2, sort_keys=True), encoding="utf-8")

    def _token(self, real_device_id: str) -> str:
        return pseudonymize("dev:" + real_device_id, self.identity_key)

    def _now(self) -> int:
        return int(time.time())

    def onboard_device(self, real_device_id: str, *, metadata: Dict[str, Any] | None = None) -> Dict[str, Any]:
        devices = self.state.setdefault("devices", {})
        record = devices.get(real_device_id, {})
        generation = int(record.get("generation", 0)) + 1 if record.get("status") == "revoked" else int(record.get("generation", 0)) or 1
        record.update(
            {
                "real_device_id": real_device_id,
                "device_token": self._token(real_device_id),
                "status": "active",
                "generation": generation,
                "onboarded_at": record.get("onboarded_at") or self._now(),
                "renewed_at": self._now(),
                "revoked_at": None,
                "recovered_at": record.get("recovered_at"),
                "metadata": metadata or record.get("metadata", {}),
            }
        )
        devices[real_device_id] = record
        self._save()
        return record

    def renew_session(self, real_device_id: str) -> Dict[str, Any]:
        record = self._record_for_device(real_device_id)
        if not record or record.get("status") != "active":
            raise KeyLifecycleError(f"cannot renew inactive device: {real_device_id}")
        record["generation"] = int(record.get("generation", 1)) + 1
        record["renewed_at"] = self._now()
        self._save()
        return record

    def revoke_device(self, real_device_id: str, *, reason: str = "") -> Dict[str, Any]:
        record = self._record_for_device(real_device_id)
        if not record:
            record = self.onboard_device(real_device_id)
        record["status"] = "revoked"
        record["revoked_at"] = self._now()
        record["revocation_reason"] = reason
        self._save()
        return record

    def recover_device(self, real_device_id: str, *, metadata: Dict[str, Any] | None = None) -> Dict[str, Any]:
        record = self._record_for_device(real_device_id)
        if not record:
            return self.onboard_device(real_device_id, metadata=metadata)
        record["status"] = "active"
        record["generation"] = int(record.get("generation", 1)) + 1
        record["renewed_at"] = self._now()
        record["recovered_at"] = self._now()
        record["revoked_at"] = None
        if metadata:
            record["metadata"] = metadata
        self._save()
        return record

    def re_enroll_device(self, real_device_id: str, *, metadata: Dict[str, Any] | None = None) -> Dict[str, Any]:
        return self.recover_device(real_device_id, metadata=metadata)

    def _record_for_device(self, real_device_id: str) -> Dict[str, Any] | None:
        return self.state.get("devices", {}).get(real_device_id)

    def _record_for_token(self, device_token: str) -> Dict[str, Any] | None:
        for record in self.state.get("devices", {}).values():
            if record.get("device_token") == device_token:
                return record
        return None

    def is_device_active(self, real_device_id: str) -> bool:
        record = self._record_for_device(real_device_id)
        if not record:
            return self.allow_unknown
        return record.get("status") == "active"

    def is_token_active(self, device_token: str) -> bool:
        record = self._record_for_token(device_token)
        if not record:
            return self.allow_unknown
        return record.get("status") == "active"

    def assert_can_publish(self, real_device_id: str) -> None:
        if not self.is_device_active(real_device_id):
            raise KeyLifecycleError(f"device revoked or not onboarded: {real_device_id}")

    def assert_can_decrypt(self, device_token: str) -> None:
        if not self.is_token_active(device_token):
            raise KeyLifecycleError(f"device token revoked or not onboarded: {device_token}")

