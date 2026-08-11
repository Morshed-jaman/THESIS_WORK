from __future__ import annotations

import os
import time
from typing import Optional, Tuple

from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Hash import SHA256

from centralhub.ascon import ascon128_encrypt, ascon128_decrypt
from .message import HybridEnvelope, build_ad


class CryptoError(Exception):
    """Cryptographic failure (authentication failure, misuse, etc.)."""


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def derive_master_key(device: str) -> bytes:
    """Derive a deterministic 128-bit master key per device for the demo.

    In a real deployment this should come from secure provisioning (PSK, PKI,
    secure element, etc.). We keep it deterministic here so tests and benchmarks
    are reproducible.
    """
    h = SHA256.new(data=device.encode("utf-8")).digest()
    return h[:16]


# --- ASCON key-wrap (session key protection) ---------------------------------

def ascon_wrap_key(master_key: bytes, session_key: bytes, ad: bytes) -> Tuple[bytes, bytes, bytes]:
    """Wrap (encrypt+authenticate) the 32-byte session key using ASCON-128 AEAD."""
    if len(master_key) != 16:
        raise CryptoError("master_key must be 16 bytes for ASCON-128")
    if len(session_key) != 32:
        raise CryptoError("session_key must be 32 bytes (ChaCha20-Poly1305 key)")
    nonce = random_bytes(16)
    ct, tag = ascon128_encrypt(master_key, nonce, ad, session_key)
    return nonce, ct, tag


def ascon_unwrap_key(master_key: bytes, nonce: bytes, ct: bytes, tag: bytes, ad: bytes) -> bytes:
    """Unwrap the session key. Raises CryptoError on authentication failure."""
    try:
        return ascon128_decrypt(master_key, nonce, ad, ct, tag)
    except ValueError as e:
        raise CryptoError("ASCON tag verification failed (keywrap tampered).") from e


# --- ChaCha20-Poly1305 payload protection ------------------------------------

def chacha_encrypt(session_key: bytes, plaintext: bytes, ad: bytes) -> Tuple[bytes, bytes, bytes]:
    nonce = random_bytes(12)
    cipher = ChaCha20_Poly1305.new(key=session_key, nonce=nonce)
    cipher.update(ad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return nonce, ct, tag


def chacha_decrypt(session_key: bytes, nonce: bytes, ct: bytes, tag: bytes, ad: bytes) -> bytes:
    cipher = ChaCha20_Poly1305.new(key=session_key, nonce=nonce)
    cipher.update(ad)
    try:
        return cipher.decrypt_and_verify(ct, tag)
    except ValueError as e:
        raise CryptoError("ChaCha20-Poly1305 tag verification failed (payload tampered).") from e


# --- Hybrid API ---------------------------------------------------------------

def hybrid_encrypt(
    device: str,
    topic: str,
    seq: int,
    plaintext: bytes,
    content_type: str = "application/octet-stream",
    ts: Optional[int] = None,
) -> HybridEnvelope:
    """Hybrid encrypt: ASCON wraps session key, ChaCha encrypts payload.

    AD binds metadata (device/topic/seq/timestamp/content_type) to both AEAD layers.
    """
    if ts is None:
        ts = int(time.time())

    master_key = derive_master_key(device)
    session_key = random_bytes(32)
    ad = build_ad(device, topic, seq, ts, content_type)

    nonce_ascon, keywrap_ct, keywrap_tag = ascon_wrap_key(master_key, session_key, ad)
    nonce_chacha, payload_ct, payload_tag = chacha_encrypt(session_key, plaintext, ad)

    return HybridEnvelope(
        v=1,
        device=device,
        topic=topic,
        seq=seq,
        ts=ts,
        content_type=content_type,
        nonce_ascon=nonce_ascon,
        keywrap_ct=keywrap_ct,
        keywrap_tag=keywrap_tag,
        nonce_chacha=nonce_chacha,
        payload_ct=payload_ct,
        payload_tag=payload_tag,
    )


def hybrid_decrypt(envelope: HybridEnvelope) -> bytes:
    """Hybrid decrypt and verify both AEAD layers."""
    master_key = derive_master_key(envelope.device)
    ad = build_ad(envelope.device, envelope.topic, envelope.seq, envelope.ts, envelope.content_type)
    session_key = ascon_unwrap_key(master_key, envelope.nonce_ascon, envelope.keywrap_ct, envelope.keywrap_tag, ad)
    return chacha_decrypt(session_key, envelope.nonce_chacha, envelope.payload_ct, envelope.payload_tag, ad)
