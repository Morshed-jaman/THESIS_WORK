# TLS-only MQTT vs Proposed Hybrid Prototype Summary

## Compared Modes

### Plain MQTT Baseline
Plain MQTT sends the MQTT payload without transport-layer encryption and without application payload encryption. In this baseline, the broker receives plaintext medical payloads.

### TLS-only MQTT Baseline
TLS-only MQTT encrypts the network channel between the MQTT client and broker. This protects data in transit on that channel, but the TLS session terminates at the broker, so the broker can process the MQTT payload as plaintext.

### My VS Code Hybrid Prototype
The benchmark uses the repository's existing `centralhub.framework.secure.SecureFramework` through `tools/hybrid_adapter.py`. That prototype performs ASCON-based control-plane/session-key protection, ChaCha20-Poly1305 payload encryption, identity pseudonymization, sequence-number replay protection, topic/context binding, and AEAD tag-based tamper detection before MQTT publishing.

### TLS + My Hybrid Prototype
This optional mode publishes the existing hybrid ciphertext envelope over a TLS MQTT connection when a TLS broker and certificate configuration are available. If TLS is unavailable, rows are marked as skipped in the CSV.

## Required Thesis Wording

TLS-only MQTT provides strong channel-level protection between the MQTT client and broker. However, once the TLS session terminates at the broker, the broker can process plaintext MQTT payloads. In contrast, the proposed hybrid prototype encrypts the medical payload before MQTT publishing. Therefore, the broker only forwards ciphertext and cannot access plaintext medical data.

The proposed hybrid prototype is not intended to replace TLS in all deployments. Instead, it provides an additional payload-level protection layer for MQTT-based medical IoT systems where the broker should not be trusted with plaintext medical data.

## Security Interpretation

TLS protects the transport channel between an MQTT client and the MQTT broker. The proposed hybrid prototype protects the payload before it is handed to MQTT. Therefore, TLS-only MQTT still permits broker-side plaintext processing after TLS termination, while the hybrid prototype lets the broker act as an untrusted ciphertext forwarder.

Replay and tampering are handled at subscriber-side verification through `SecureFramework.decrypt_and_validate`. The subscriber checks the sequence number with the replay window before accepting a message, reconstructs associated data that binds device pseudonym, topic, sequence, timestamp, content type, key id, patient pseudonym, and critical flag, and then verifies the ASCON/ChaCha20-Poly1305 AEAD tags. Replayed messages and modified ciphertext or metadata are rejected before plaintext is delivered.

## Benchmark Run Notes

- Plain MQTT probe: available
- TLS MQTT probe: available
- Hybrid replay rejected: true
- Hybrid tamper rejected: true
- Hybrid security check note: ok
- Plain MQTT: ok
- TLS-only MQTT: ok
- My Hybrid Prototype: ok
- TLS + My Hybrid Prototype: ok

## Outputs

- CSV: `results\tls_vs_hybrid_prototype_results.csv`
- Latency graph: `results\tls_vs_hybrid_latency.png`
- Overhead graph: `results\tls_vs_hybrid_overhead.png`
- Throughput graph: `results\tls_vs_hybrid_throughput.png`
- Security features graph: `results\tls_vs_hybrid_security_features.png`
- Combined graph: `results\tls_vs_hybrid_combined_performance_features.png`

Figure 4.X: TLS-only MQTT compared with the proposed hybrid prototype. TLS protects the transport channel, whereas the proposed hybrid prototype protects the medical payload before publication, ensuring that the MQTT broker forwards only ciphertext.
