from __future__ import annotations

import base64
import hmac
import hashlib
from dataclasses import dataclass

# Identity protection:
# We avoid sending the real device identifier in clear form.
# Each device derives a stable pseudonym token using HMAC-SHA256.
# In a real deployment, the secret key should be provisioned securely per device.

def pseudonymize(device_id: str, identity_key: bytes, out_len: int = 16) -> str:
    """Return a URL-safe pseudonym token for a device id."""
    mac = hmac.new(identity_key, device_id.encode("utf-8"), hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(mac[:out_len]).decode("ascii").rstrip("=")
    return token

@dataclass(frozen=True)
class IdentityContext:
    identity_key: bytes
    pseudonym_len: int = 16

    def token(self, real_device_id: str) -> str:
        return pseudonymize(real_device_id, self.identity_key, self.pseudonym_len)
