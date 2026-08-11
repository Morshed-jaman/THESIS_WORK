# Hybrid Security Framework for MQTT-based IoT Medical Systems (P2)

This repository contains a **working prototype** of a hybrid, lightweight security framework designed for MQTT-based IoT systems, with a focus on **medical telemetry** use-cases.

## Core Contributions (Prototype Upgrades)
- **On-device execution on ESP32:** full pipeline, no trusted intermediary.
- **Hybrid control–data plane security:** ASCON-128 AEAD for key/control protection + ChaCha20-Poly1305 for payload encryption.
- **Identity protection:** device/patient identifiers are **pseudonymized** using HMAC (no clear identifiers on the wire).
- **Policy-driven adaptation:** selects `ASCON_ONLY` for small payloads, `HYBRID` for larger payloads and critical alerts.
- **Key lifecycle:** session keys rotate every N messages or T seconds.
- **Replay protection:** sliding-window replay defense with sequence numbers.
- **Reproducible evaluation:** tests, benchmarks, AEAD comparison, attack simulation, energy model, and scalability simulation.

## Setup
```powershell
pip install -r requirements.txt
```

## Correctness Tests
```powershell
python -m unittest discover -s tests -v
```

## Benchmarks (CSV + graphs)
```powershell
python tools/run_benchmarks.py --out evaluation --seed 123
python tools/compare_aead.py --out evaluation --seed 123
python tools/verify_esp32_vectors.py
python tools/parse_esp32_csv.py esp32_serial.log
python benchmark_hybrid_reference.py --csv
```

## Security Attack Simulation (outputs CSV)
```powershell
python tools/attack_sim.py --out evaluation --topic centralhub/test
```

## Analytic Energy Model (outputs CSV)
```powershell
python tools/energy_model.py --out evaluation --overhead 92
```

## Prototype Extension for Defense Readiness
These additions keep the ASCON-128 + ChaCha20-Poly1305 thesis core intact while adding deployment-facing checks around it: hospital-style mixed traffic, role/topic authorization, JSON-backed key lifecycle simulation, scalability stress, hardware-readiness estimation, and a defense summary.

Run the new workload and stress evaluations:
```powershell
python tools/hospital_workload_sim.py
python tools/scalability_stress.py
```

Generate ESP32 / ARM Cortex-M style readiness estimates without requiring physical hardware:
```powershell
python hardware_ready/hardware_estimator.py
```

Generate the defense summary after CSV outputs exist:
```powershell
python tools/generate_defense_summary.py
```

Run the pytest suite:
```powershell
pytest
# If pytest is installed but not on PATH:
python -m pytest
```

Expected new outputs:
- `evaluation/csv/hospital_workload_results.csv`
- `evaluation/csv/scalability_stress_results.csv`
- `evaluation/csv/hardware_readiness.csv`
- `evaluation/hardware_readiness_report.md`
- `evaluation/defense_summary.md`
- new graphs under `evaluation/graphs/`

## On-device ESP32 flow (no intermediary)

Configure Mosquitto with `listener 1883 0.0.0.0` and `allow_anonymous true`, then start the broker:

```powershell
mosquitto -v -c mosquitto.conf
```

Start the subscriber:

```powershell
python -m centralhub.mqtt.subscriber --topic iomt/sensor/secure --device esp32_medical_node_01
```

Flash `esp32_firmware/prism_secure_sensor_node.ino` using the PubSubClient, Crypto, SparkFun MAX3010x, DallasTemperature, and OneWire Arduino libraries. The ESP32 performs the full ASCON-128 key wrap, ChaCha20-Poly1305 payload encryption, and HMAC-SHA256 pseudonymization pipeline before publishing the finished envelope directly to `iomt/sensor/secure`.

For offline measurements, flash `esp32_firmware/prism_bench_offline.ino`, capture its serial output to `esp32_serial.log`, then run:

```powershell
python tools/parse_esp32_csv.py esp32_serial.log
```

## Folder Guide
- `centralhub/framework/`: policy, identity protection, key lifecycle, end-to-end secure API
- `hardware_ready/`: ESP32 / ARM Cortex-M style readiness estimators and profiles
- `centralhub/hybrid/`: baseline hybrid crypto utilities (kept for reference)
- `centralhub/mqtt/`: MQTT publisher/subscriber demo using the framework
- `esp32_firmware/`: canonical sensor-node firmware and offline on-device crypto benchmark
- `legacy/`: deprecated intermediary implementations retained for reference only
- `tests/`: unit tests (correctness + replay/tamper)
- `tools/`: benchmarks, AEAD comparison, attack simulation, energy model, scalability simulation
- `evaluation/`: generated CSV and graphs

See `docs/ieee_summary.md` for IEEE-ready framing and evidence checklist.
