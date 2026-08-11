# IEEE-ready framing: Hybrid Security Framework for MQTT-based IoT Medical Systems

## Problem context (Medical IoT)
Medical IoT devices (e.g., ECG, SpO2, infusion monitoring) publish telemetry over MQTT. Such data must be protected against:
- eavesdropping (privacy of health data),
- tampering (patient safety),
- replay (false/old readings),
- cross-topic injection (routing misuse).

## Key idea: control-plane vs data-plane security
- **Control-plane protection (ASCON-128 AEAD):** protects session material and binds identity/topic metadata.
- **Data-plane protection (ChaCha20-Poly1305):** encrypts and authenticates payload efficiently for larger messages.

## Identity protection
Real identifiers are not transmitted in clear form. The framework uses an HMAC-based pseudonym token (stable per device/patient) to reduce identity leakage over MQTT while keeping authentication binding via Associated Data.

## Policy-driven adaptation
A policy layer selects the protection mode:
- `ASCON_ONLY` for tiny payloads (reduces percentage overhead),
- `HYBRID` for larger payloads and critical medical alerts.

## Key lifecycle
Per-device session keys are rotated:
- every N messages, or
- after a time threshold.

## Evidence you can show
1. **Unit tests** (correctness + tamper + replay)
2. **Benchmark graphs** (time & overhead)
3. **On-device ESP32 MQTT demo** (direct encrypted publication, OK decrypt + replay dropped)
4. **Attack simulation** (CSV: attack_results.csv)
5. **Analytic energy model** (CSV: energy_model.csv)
6. **Scalability simulation** (multi-device publish load)

## Commands (one-liners)
- Tests: `python -m unittest discover -s tests -v`
- Benchmarks: `python tools/run_benchmarks.py --out evaluation --seed 123`
- AEAD compare: `python tools/compare_aead.py --out evaluation --seed 123`
- Attacks: `python tools/attack_sim.py --out evaluation --topic centralhub/test`
- Energy model: `python tools/energy_model.py --out evaluation --overhead 92`
- MQTT subscriber: `python -m centralhub.mqtt.subscriber --topic iomt/sensor/secure --device esp32_medical_node_01`
- On-device publisher: flash `esp32_firmware/prism_secure_sensor_node.ino`; it publishes the completed encrypted envelope directly from the ESP32.
- Replay proof: run publisher again with same `--seq 1`
