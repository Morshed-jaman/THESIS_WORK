# Windows Mosquitto TLS Setup

The earlier benchmark reported the broker as unavailable because no MQTT broker was listening on `127.0.0.1:1883` or `127.0.0.1:8883`. On Windows this usually means Mosquitto was not started, the TLS listener was not configured, or the TLS certificate files were missing.

This setup does not require OpenSSL. Certificates are generated with Python's `cryptography` library.

## 1. Install Cryptography

```powershell
python -m pip install cryptography
```

## 2. Generate TLS Certificates And Config

```powershell
python tools/setup_tls_mosquitto.py
```

This creates or updates:

```text
certs/ca.key
certs/ca.crt
certs/server.key
certs/server.csr
certs/server.crt
mosquitto_tls.conf
```

The generated certificate uses `CN=localhost` and includes:

```text
DNS:localhost
IP:127.0.0.1
```

The generated `mosquitto_tls.conf` uses absolute Windows paths:

```text
listener 8883
cafile D:\CSE_21201016_BRAC\Thesis\final_p2\certs\ca.crt
certfile D:\CSE_21201016_BRAC\Thesis\final_p2\certs\server.crt
keyfile D:\CSE_21201016_BRAC\Thesis\final_p2\certs\server.key
require_certificate false
allow_anonymous true
```

## 3. Start Plain MQTT Broker In Terminal 1

```powershell
powershell -ExecutionPolicy Bypass -File tools/start_mosquitto_plain.ps1
```

## 4. Start TLS MQTT Broker In Terminal 2

```powershell
powershell -ExecutionPolicy Bypass -File tools/start_mosquitto_tls.ps1
```

## 5. Run Benchmark In Terminal 3

The actual benchmark script in this repository is:

```text
tools/tls_vs_hybrid_prototype_benchmark.py
```

It uses `--broker`, `--plain-port`, `--tls-port`, `--iters`, and `--tls-ca-cert`.

Use this command:

```powershell
python tools/tls_vs_hybrid_prototype_benchmark.py --broker 127.0.0.1 --plain-port 1883 --tls-port 8883 --topic medical/vitals --iters 10 --tls-ca-cert certs/ca.crt
```

Note: the requested command used `--host`, `--mqtt-port`, `--runs`, and `--cafile`, but those are not the options currently implemented by this benchmark script.

## TLS Validation Commands

Run the subscriber first:

```powershell
& "C:\Program Files\mosquitto\mosquitto_sub.exe" -h localhost -p 8883 --cafile certs\ca.crt -t medical/vitals -d
```

Then publish a TLS test message from another terminal:

```powershell
& "C:\Program Files\mosquitto\mosquitto_pub.exe" -h localhost -p 8883 --cafile certs\ca.crt -t medical/vitals -m "test_tls_message" -d
```

If these commands work, the TLS broker is running and the benchmark should no longer mark TLS rows as skipped.
