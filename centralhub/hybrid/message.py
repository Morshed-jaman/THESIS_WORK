from __future__ import annotations
import base64
import json
from dataclasses import dataclass
from typing import Dict, Any

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

@dataclass
class HybridEnvelope:
    v: int
    device: str
    topic: str
    seq: int
    ts: int
    content_type: str
    nonce_ascon: bytes
    keywrap_ct: bytes
    keywrap_tag: bytes
    nonce_chacha: bytes
    payload_ct: bytes
    payload_tag: bytes

    def to_json(self) -> str:
        obj = {
            "v": self.v,
            "device": self.device,
            "topic": self.topic,
            "seq": self.seq,
            "ts": self.ts,
            "content_type": self.content_type,
            "nonce_ascon": b64e(self.nonce_ascon),
            "keywrap_ct": b64e(self.keywrap_ct),
            "keywrap_tag": b64e(self.keywrap_tag),
            "nonce_chacha": b64e(self.nonce_chacha),
            "payload_ct": b64e(self.payload_ct),
            "payload_tag": b64e(self.payload_tag),
        }
        return json.dumps(obj, separators=(",", ":"), sort_keys=True)

    @staticmethod
    def from_json(s: str) -> "HybridEnvelope":
        obj: Dict[str, Any] = json.loads(s)
        return HybridEnvelope(
            v=int(obj["v"]),
            device=str(obj["device"]),
            topic=str(obj["topic"]),
            seq=int(obj["seq"]),
            ts=int(obj["ts"]),
            content_type=str(obj.get("content_type", "application/octet-stream")),
            nonce_ascon=b64d(obj["nonce_ascon"]),
            keywrap_ct=b64d(obj["keywrap_ct"]),
            keywrap_tag=b64d(obj["keywrap_tag"]),
            nonce_chacha=b64d(obj["nonce_chacha"]),
            payload_ct=b64d(obj["payload_ct"]),
            payload_tag=b64d(obj["payload_tag"]),
        )

def build_ad(device: str, topic: str, seq: int, ts: int, content_type: str) -> bytes:
    return f"v=1|device={device}|topic={topic}|seq={seq}|ts={ts}|ct={content_type}".encode("utf-8")
