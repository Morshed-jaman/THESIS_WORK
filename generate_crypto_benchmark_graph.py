import csv
from pathlib import Path

import matplotlib.pyplot as plt

payloads = [250, 512, 1024, 2048]

aes_gcm = [0.2124, 0.3498, 0.6323, 1.1973]
present = [27.5675, 55.1323, 110.2632, 220.5246]
speck = [0.0664, 0.1314, 0.2622, 0.5236]
ondevice_csv = Path("evaluation/csv/esp32_ondevice_results.csv")
if ondevice_csv.exists():
    with ondevice_csv.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    hybrid_payloads = [int(row["payload_bytes"]) for row in rows]
    hybrid = [float(row["avg_ms"]) for row in rows]
else:
    # TODO fill from esp32_ondevice_results.csv
    hybrid_payloads = [233]
    hybrid = [0.490]

plt.figure(figsize=(12, 7))

plt.plot(payloads, aes_gcm, marker='o', linewidth=2.5, label='AES-GCM (ESP32)')
plt.plot(payloads, present, marker='s', linewidth=2.5, label='PRESENT-80 (ESP32)')
plt.plot(payloads, speck, marker='^', linewidth=2.5, label='SPECK64/128 (ESP32)')
plt.plot(hybrid_payloads, hybrid, marker='D', linewidth=2.5, label='Hybrid ASCON-ChaCha20 (ESP32, on-device)')

plt.yscale('log')

plt.title(
    'Crypto Benchmark: Average Encryption Time by Payload Size',
    fontsize=15,
    fontweight='bold'
)

plt.xlabel('Payload Size (bytes)', fontsize=12, labelpad=10)
plt.ylabel('Average Encryption Time (ms, log scale)', fontsize=12)

plt.grid(True, which='both', linestyle='--', alpha=0.5)
plt.legend(fontsize=10)

plt.subplots_adjust(bottom=0.20)

plt.figtext(
    0.5,
    0.04,
    'All schemes measured on-device on the ESP32 (Xtensa LX6).',
    ha='center',
    fontsize=9
)

plt.savefig('crypto_benchmark_with_hybrid.png', dpi=300, bbox_inches='tight')
plt.show()
