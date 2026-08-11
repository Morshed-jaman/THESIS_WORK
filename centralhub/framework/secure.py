from __future__ import annotations

import base64
import json
import os
import time
from typing import Optional, Dict, Any, Tuple

from Crypto.Cipher import ChaCha20_Poly1305

from centralhub.ascon import ascon128_encrypt, ascon128_decrypt
from centralhub.hybrid.crypto import random_bytes  # small helper
from centralhub.hybrid.replay import ReplayWindow
from .access_control import AccessController
from .identity import IdentityContext, pseudonymize
from .key_mgmt import KeyManager
from .key_lifecycle import KeyLifecycleManager
from .policy import SecurityPolicy

def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def build_ad(
    device_token: str,
    topic: str,
    seq: int,
    ts: int,
    content_type: str,
    mode: str,
    key_id: int,
    patient_token: str = "",
    critical: bool = False,
) -> bytes:
    # Associated Data binds metadata to ciphertext integrity.
    return (
        f"v=2|mode={mode}|dev={device_token}|topic={topic}|seq={seq}|ts={ts}|ct={content_type}|kid={key_id}|pat={patient_token}|crit={int(critical)}"
        .encode("utf-8")
    )

def ascon_only_encrypt(master_key: bytes, ad: bytes, plaintext: bytes) -> Tuple[bytes, bytes, bytes]:
    nonce = random_bytes(16)
    ct, tag = ascon128_encrypt(master_key, nonce, ad, plaintext)
    return nonce, ct, tag

def ascon_only_decrypt(master_key: bytes, nonce: bytes, ad: bytes, ct: bytes, tag: bytes) -> bytes:
    return ascon128_decrypt(master_key, nonce, ad, ct, tag)

def hybrid_encrypt(master_key: bytes, session_key: bytes, ad: bytes, plaintext: bytes) -> Dict[str, bytes]:
    # Wrap session key using ASCON
    nonce_ascon = random_bytes(16)
    keywrap_ct, keywrap_tag = ascon128_encrypt(master_key, nonce_ascon, ad, session_key)

    # Encrypt payload using ChaCha20-Poly1305
    nonce_chacha = random_bytes(12)
    ch = ChaCha20_Poly1305.new(key=session_key, nonce=nonce_chacha)
    ch.update(ad)
    payload_ct, payload_tag = ch.encrypt_and_digest(plaintext)

    return {
        "nonce_ascon": nonce_ascon,
        "keywrap_ct": keywrap_ct,
        "keywrap_tag": keywrap_tag,
        "nonce_chacha": nonce_chacha,
        "payload_ct": payload_ct,
        "payload_tag": payload_tag,
    }

def hybrid_decrypt(master_key: bytes, ad: bytes, fields: Dict[str, bytes]) -> bytes:
    session_key = ascon128_decrypt(
        master_key,
        fields["nonce_ascon"],
        ad,
        fields["keywrap_ct"],
        fields["keywrap_tag"],
    )
    ch = ChaCha20_Poly1305.new(key=session_key, nonce=fields["nonce_chacha"])
    ch.update(ad)
    return ch.decrypt_and_verify(fields["payload_ct"], fields["payload_tag"])

class SecureFramework:
    """End-to-end framework: identity protection + policy + key lifecycle + replay defense."""

    def __init__(
        self,
        policy: SecurityPolicy | None = None,
        keys: KeyManager | None = None,
        access_controller: AccessController | None = None,
        lifecycle: KeyLifecycleManager | None = None,
    ):
        self.policy = policy or SecurityPolicy()
        self.keys = keys or KeyManager()
        self.access_controller = access_controller
        self.lifecycle = lifecycle
        if self.lifecycle is not None:
            self.lifecycle.bind_identity_key(self.keys.identity_key)
        self.identity = IdentityContext(identity_key=self.keys.identity_key)
        self.replay = {}  # device_token -> ReplayWindow

    def _window(self, device_token: str) -> ReplayWindow:
        w = self.replay.get(device_token)
        if w is None:
            w = ReplayWindow(window_size=64)
            self.replay[device_token] = w
        return w

    def encrypt(
        self,
        real_device_id: str,
        topic: str,
        plaintext: bytes,
        *,
        seq: int,
        content_type: str = "application/octet-stream",
        patient_id: str = "",
        critical: bool = False,
        ts: Optional[int] = None,
    ) -> bytes:
        ts = int(ts or time.time())
        if self.access_controller is not None:
            self.access_controller.assert_publish(real_device_id, topic)
        if self.lifecycle is not None:
            self.lifecycle.assert_can_publish(real_device_id)

        device_token = pseudonymize("dev:" + real_device_id, self.keys.identity_key)
        patient_token = pseudonymize("pat:" + patient_id, self.keys.identity_key) if patient_id else ""

        # Key lifecycle
        st, rotated = self.keys.bump_and_rotate_if_needed(
            device_token,
            self.policy.rotate_every_messages,
            self.policy.rotate_every_seconds,
        )

        mode = self.policy.choose_mode(len(plaintext), critical=critical)
        ad = build_ad(device_token, topic, seq, ts, content_type, mode, st.key_id, patient_token, critical)

        if mode == "ASCON_ONLY":
            nonce, ct, tag = ascon_only_encrypt(self.keys.master_key, ad, plaintext)
            env: Dict[str, Any] = {
                "v": 2,
                "mode": mode,
                "topic": topic,
                "dev": device_token,
                "pat": patient_token,
                "seq": seq,
                "ts": ts,
                "ct": content_type,
                "kid": st.key_id,
                "critical": int(critical),
                "rotated": int(rotated),
                "nonce": _b64e(nonce),
                "ciphertext": _b64e(ct),
                "tag": _b64e(tag),
            }
        else:
            fields = hybrid_encrypt(self.keys.master_key, st.session_key, ad, plaintext)
            env = {
                "v": 2,
                "mode": mode,
                "topic": topic,
                "dev": device_token,
                "pat": patient_token,
                "seq": seq,
                "ts": ts,
                "ct": content_type,
                "kid": st.key_id,
                "critical": int(critical),
                "rotated": int(rotated),
                "nonce_ascon": _b64e(fields["nonce_ascon"]),
                "keywrap_ct": _b64e(fields["keywrap_ct"]),
                "keywrap_tag": _b64e(fields["keywrap_tag"]),
                "nonce_chacha": _b64e(fields["nonce_chacha"]),
                "payload_ct": _b64e(fields["payload_ct"]),
                "payload_tag": _b64e(fields["payload_tag"]),
            }

        return json.dumps(env, separators=(",", ":")).encode("utf-8")

    def decrypt_and_validate(self, payload: bytes, *, expected_topic: str, subscriber_id: str = "") -> Tuple[str, int, bytes]:
        env = json.loads(payload.decode("utf-8"))
        mode = env["mode"]
        topic = env["topic"]
        device_token = env["dev"]
        seq = int(env["seq"])
        ts = int(env["ts"])
        content_type = env.get("ct", "application/octet-stream")
        key_id = int(env.get("kid", 1))
        patient_token = env.get("pat", "")
        critical = bool(int(env.get("critical", 0)))

        if topic != expected_topic:
            raise ValueError(f"topic mismatch: expected {expected_topic}, got {topic}")

        if self.access_controller is not None and subscriber_id:
            self.access_controller.assert_subscribe(subscriber_id, topic)
        if self.lifecycle is not None:
            self.lifecycle.assert_can_decrypt(device_token)

        # Replay check (window-based)
        w = self._window(device_token)
        if not w.check_and_update(seq):
            raise ValueError(f"REPLAY/OLD dropped: device={device_token} seq={seq}")

        ad = build_ad(device_token, topic, seq, ts, content_type, mode, key_id, patient_token, critical)

        if mode == "ASCON_ONLY":
            pt = ascon_only_decrypt(
                self.keys.master_key,
                _b64d(env["nonce"]),
                ad,
                _b64d(env["ciphertext"]),
                _b64d(env["tag"]),
            )
        else:
            fields = {
                "nonce_ascon": _b64d(env["nonce_ascon"]),
                "keywrap_ct": _b64d(env["keywrap_ct"]),
                "keywrap_tag": _b64d(env["keywrap_tag"]),
                "nonce_chacha": _b64d(env["nonce_chacha"]),
                "payload_ct": _b64d(env["payload_ct"]),
                "payload_tag": _b64d(env["payload_tag"]),
            }
            pt = hybrid_decrypt(self.keys.master_key, ad, fields)

        return device_token, seq, pt
