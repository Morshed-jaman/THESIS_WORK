# Hardware Readiness Report

This report estimates whether the existing ASCON-128 and ChaCha20-Poly1305 message framework is ready for ESP32 / ARM Cortex-M style evaluation.

No ESP32 or ARM Cortex-M hardware run is claimed here. Host timing, analytic RAM estimates, and configurable current/voltage values are used as placeholders so real board values can be inserted later.

## Outputs

- CSV: `evaluation/csv/hardware_readiness.csv`
- Real hardware placeholder columns: `real_hardware_encrypt_ms`, `real_hardware_decrypt_ms`

## Target Profiles

| Target | Payload Range | Estimated RAM Range | Estimated Encrypt Range | Estimated Decrypt Range |
| --- | --- | --- | --- | --- |
| ARM Cortex-M4-class | 64-4096 bytes | 1211-10764 bytes | 2.0998-3.9909 ms | 2.0539-3.8300 ms |
| ESP32-class | 64-4096 bytes | 1211-10764 bytes | 1.0499-1.9954 ms | 1.0270-1.9150 ms |

## Interpretation

The estimator tracks payload buffer size, serialized envelope size, fixed scratch memory, operation time, and active-mode energy. These are deployment-readiness estimates only; real hardware deployment remains future work, and final claims require flashing the same message format to target hardware and replacing the placeholder columns with measured values.
