from __future__ import annotations

class ReplayWindow:
    """Sliding-window replay protection using a bitmask."""

    def __init__(self, window_size: int = 64):
        if window_size <= 0 or window_size > 1024:
            raise ValueError("window_size must be 1..1024")
        self.W = window_size
        self.max_seq = -1
        self.bitmap = 0

    def check_and_update(self, seq: int) -> bool:
        if seq < 0:
            return False

        if self.max_seq == -1:
            self.max_seq = seq
            self.bitmap = 1
            return True

        if seq > self.max_seq:
            shift = seq - self.max_seq
            if shift >= self.W:
                self.bitmap = 0
            else:
                self.bitmap = (self.bitmap << shift) & ((1 << self.W) - 1)
            self.bitmap |= 1
            self.max_seq = seq
            return True

        delta = self.max_seq - seq
        if delta >= self.W:
            return False
        mask = 1 << delta
        if self.bitmap & mask:
            return False
        self.bitmap |= mask
        return True
