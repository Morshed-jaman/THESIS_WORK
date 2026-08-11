# Defense Summary

## Current Prototype Evidence

The current prototype proves encryption/decryption, MQTT exchange, replay protection, tamper detection, benchmarking, scalability simulation, energy estimation, and CSV/graph based evaluation outputs.

- Encryption/decryption and tamper detection are covered by the ASCON-ChaCha framework tests and attack simulation.
- MQTT exchange remains available through the existing Mosquitto publisher/subscriber demo.
- Replay protection is enforced with sequence-number sliding windows.
- Benchmarking and energy/scalability evidence remain CSV-driven for repeatability.

## New Defense-Readiness Extensions

This extension improves defense-readiness through hospital workload simulation, access control, key lifecycle simulation, scalability stress testing, hardware-readiness estimation, and a scoped comparison against baseline designs.

- Hospital workload rows: 120
- Hardware readiness rows: 12
- Scalability stress rows: 4
- Attack simulation rows: 4
- Benchmark rows: 9

## Important Boundary

Real ESP32 / ARM Cortex-M deployment remains future work. The hardware-readiness layer estimates memory, timing, and energy using configurable profiles and placeholder columns for later board measurements; it does not claim completed hardware validation.

## Scoped Baseline Comparison

Within this thesis context, the hybrid ASCON-ChaCha20 message-level design is better suited than the listed baselines because it combines lightweight control/key protection, efficient payload encryption, end-to-end broker-untrusted MQTT security, replay resistance, associated-data topic binding, and identity pseudonymization. This is a scoped prototype claim, not a universal claim that the hybrid is better than every cryptographic design.

| Criterion | Hybrid ASCON-ChaCha message framework | Single ASCON baseline | Single ChaCha20-Poly1305 baseline | TLS-only MQTT |
| --- | --- | --- | --- | --- |
| End-to-end security with an untrusted broker | Message-level AEAD protects payloads and bound metadata beyond broker transport. | Can protect messages, but large payload throughput is less attractive in this prototype context. | Can protect payloads, but does not model lightweight key/control wrapping separately. | Protects transport hops, but the broker terminates TLS and can observe plaintext unless extra message encryption is added. |
| Constrained control metadata and key handling | ASCON-128 is used for compact key/control protection aligned with lightweight-device goals. | Good lightweight fit for small messages, but less flexible for mixed payload sizes. | Fast payload cipher, but not the thesis lightweight control-plane focus. | Relies on session transport security and broker trust rather than per-message key wrapping. |
| Mixed small telemetry and larger medical payloads | Policy can use ASCON-only for tiny data and hybrid ASCON-wrap plus ChaCha payloads for larger data. | Simple design, but one algorithm must carry both tiny and larger payload cases. | Strong for larger payloads, but less tailored to lightweight metadata/key wrapping claims. | Payload size handling is mostly a transport concern; end-to-end message protection is not inherent. |
| Replay resistance and associated-data binding | Device, topic, sequence, timestamp, context, key id, and patient token are bound into AEAD associated data. | Can bind AD too, but this baseline lacks the thesis hybrid payload/key separation. | Can bind AD too, but this baseline lacks ASCON lightweight key/control protection. | TLS record protection does not by itself enforce MQTT topic/sequence/patient binding at the application layer. |
| Identity protection | Pseudonymized device and patient tokens avoid clear identifiers in message envelopes. | Possible with extra framework code, but not a property of the algorithm alone. | Possible with extra framework code, but not a property of the algorithm alone. | TLS hides traffic on a hop, but broker-side plaintext identifiers remain visible in typical deployments. |

## Defense Position

The prototype is stronger without changing the thesis core: ASCON-128 still protects session keys/control metadata, ChaCha20-Poly1305 still encrypts medical payloads, identity pseudonymization and associated-data binding remain intact, and the new layers add deployment-facing checks around the existing design.
