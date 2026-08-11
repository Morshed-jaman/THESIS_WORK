from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class SecurityPolicy:
    """Policy that selects protection mode based on context.

    Modes:
      - ASCON_ONLY: good for tiny payloads where fixed overhead dominates.
      - HYBRID: wraps session key with ASCON and encrypts payload with ChaCha20-Poly1305.
    """
    ascon_only_max_payload: int = 256
    rotate_every_messages: int = 100
    rotate_every_seconds: int = 300  # 5 minutes

    def choose_mode(self, payload_len: int, critical: bool = False) -> str:
        # Medical alerts (critical=True) stay in HYBRID to maximize robustness.
        if critical:
            return "HYBRID"
        return "ASCON_ONLY" if payload_len <= self.ascon_only_max_payload else "HYBRID"
