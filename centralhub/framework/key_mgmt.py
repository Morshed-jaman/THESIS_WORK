from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Dict, Tuple

def random_bytes(n: int) -> bytes:
    return os.urandom(n)

def _from_env_hex(name: str) -> bytes | None:
    v = os.environ.get(name, "").strip()
    if not v:
        return None
    try:
        return bytes.fromhex(v)
    except ValueError:
        raise ValueError(f"{name} must be hex-encoded bytes")

# Demo defaults (shared across publisher/subscriber if env vars are not set).
# For a real deployment, provision secrets securely and DO NOT hardcode.
DEFAULT_MASTER_KEY = bytes.fromhex("00112233445566778899aabbccddeeff")  # 16 bytes
DEFAULT_IDENTITY_KEY = bytes.fromhex(
    "0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100"
)  # 32 bytes

@dataclass
class KeyState:
    session_key: bytes
    key_id: int = 1
    issued_at: float = field(default_factory=time.time)
    msg_count: int = 0

    def should_rotate(self, rotate_every_messages: int, rotate_every_seconds: int) -> bool:
        return (self.msg_count >= rotate_every_messages) or ((time.time() - self.issued_at) >= rotate_every_seconds)

    def rotate(self) -> None:
        self.session_key = random_bytes(32)  # ChaCha20 key size
        self.key_id += 1
        self.issued_at = time.time()
        self.msg_count = 0

class KeyManager:
    """Holds shared keys and per-device session state for the thesis prototype.

    - master_key: used by ASCON for key wrapping (and ASCON-only mode)
    - identity_key: used to pseudonymize device/patient identifiers

    Keys can be provided via environment variables:
      - CENTRALHUB_MASTER_KEY_HEX (16 bytes hex)
      - CENTRALHUB_IDENTITY_KEY_HEX (32 bytes hex)

    If not provided, demo defaults are used so that independent processes (publisher/subscriber)
    still interoperate out-of-the-box.
    """

    def __init__(self, master_key: bytes | None = None, identity_key: bytes | None = None):
        env_master = _from_env_hex("CENTRALHUB_MASTER_KEY_HEX")
        env_ident = _from_env_hex("CENTRALHUB_IDENTITY_KEY_HEX")
        self.master_key = master_key or env_master or DEFAULT_MASTER_KEY
        self.identity_key = identity_key or env_ident or DEFAULT_IDENTITY_KEY
        self._states: Dict[str, KeyState] = {}

    def get_or_create(self, device_token: str) -> KeyState:
        st = self._states.get(device_token)
        if st is None:
            st = KeyState(session_key=random_bytes(32))
            self._states[device_token] = st
        return st

    def bump_and_rotate_if_needed(self, device_token: str, rotate_every_messages: int, rotate_every_seconds: int) -> Tuple[KeyState, bool]:
        st = self.get_or_create(device_token)
        st.msg_count += 1
        rotated = False
        if st.should_rotate(rotate_every_messages, rotate_every_seconds):
            st.rotate()
            rotated = True
        return st, rotated
