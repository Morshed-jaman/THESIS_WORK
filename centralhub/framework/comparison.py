from __future__ import annotations

from typing import Dict, List


def thesis_context_comparison() -> List[Dict[str, str]]:
    """Return a scoped comparison for MQTT medical IoT, not a universal ranking."""

    return [
        {
            "criterion": "End-to-end security with an untrusted broker",
            "hybrid_ascon_chacha": "Message-level AEAD protects payloads and bound metadata beyond broker transport.",
            "single_ascon": "Can protect messages, but large payload throughput is less attractive in this prototype context.",
            "single_chacha": "Can protect payloads, but does not model lightweight key/control wrapping separately.",
            "tls_only_mqtt": "Protects transport hops, but the broker terminates TLS and can observe plaintext unless extra message encryption is added.",
        },
        {
            "criterion": "Constrained control metadata and key handling",
            "hybrid_ascon_chacha": "ASCON-128 is used for compact key/control protection aligned with lightweight-device goals.",
            "single_ascon": "Good lightweight fit for small messages, but less flexible for mixed payload sizes.",
            "single_chacha": "Fast payload cipher, but not the thesis lightweight control-plane focus.",
            "tls_only_mqtt": "Relies on session transport security and broker trust rather than per-message key wrapping.",
        },
        {
            "criterion": "Mixed small telemetry and larger medical payloads",
            "hybrid_ascon_chacha": "Policy can use ASCON-only for tiny data and hybrid ASCON-wrap plus ChaCha payloads for larger data.",
            "single_ascon": "Simple design, but one algorithm must carry both tiny and larger payload cases.",
            "single_chacha": "Strong for larger payloads, but less tailored to lightweight metadata/key wrapping claims.",
            "tls_only_mqtt": "Payload size handling is mostly a transport concern; end-to-end message protection is not inherent.",
        },
        {
            "criterion": "Replay resistance and associated-data binding",
            "hybrid_ascon_chacha": "Device, topic, sequence, timestamp, context, key id, and patient token are bound into AEAD associated data.",
            "single_ascon": "Can bind AD too, but this baseline lacks the thesis hybrid payload/key separation.",
            "single_chacha": "Can bind AD too, but this baseline lacks ASCON lightweight key/control protection.",
            "tls_only_mqtt": "TLS record protection does not by itself enforce MQTT topic/sequence/patient binding at the application layer.",
        },
        {
            "criterion": "Identity protection",
            "hybrid_ascon_chacha": "Pseudonymized device and patient tokens avoid clear identifiers in message envelopes.",
            "single_ascon": "Possible with extra framework code, but not a property of the algorithm alone.",
            "single_chacha": "Possible with extra framework code, but not a property of the algorithm alone.",
            "tls_only_mqtt": "TLS hides traffic on a hop, but broker-side plaintext identifiers remain visible in typical deployments.",
        },
    ]


def comparison_markdown() -> str:
    rows = thesis_context_comparison()
    headers = [
        "Criterion",
        "Hybrid ASCON-ChaCha message framework",
        "Single ASCON baseline",
        "Single ChaCha20-Poly1305 baseline",
        "TLS-only MQTT",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(
                [
                    row["criterion"],
                    row["hybrid_ascon_chacha"],
                    row["single_ascon"],
                    row["single_chacha"],
                    row["tls_only_mqtt"],
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def scoped_conclusion() -> str:
    return (
        "Within this thesis context, the hybrid ASCON-ChaCha20 message-level design is better suited "
        "than the listed baselines because it combines lightweight control/key protection, efficient "
        "payload encryption, end-to-end broker-untrusted MQTT security, replay resistance, associated-data "
        "topic binding, and identity pseudonymization. This is a scoped prototype claim, not a universal "
        "claim that the hybrid is better than every cryptographic design."
    )

