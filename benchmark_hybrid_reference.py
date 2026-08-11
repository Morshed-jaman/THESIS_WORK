"""Host reference benchmark with outputs byte-identical to on-device firmware.

Parity is validated by the shared ESP32/Python known-answer self-test vectors.
"""

import json
import time
import statistics
import sys
import random
import argparse
import csv
from pathlib import Path
from typing import Dict, Any

# Make sure project root is importable
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from centralhub.framework.secure import SecureFramework


SECURE_TOPIC = "iomt/sensor/secure"
DEVICE_ID = "esp32_medical_node_01"
PATIENT_ID = "patient_demo_01"
CONTENT_TYPE = "application/json"
CRITICAL = True

PAYLOAD_SIZES = [250, 512, 1024, 2048]
ROUNDS = 30


def build_medical_payload(target_size: int, seq: int) -> bytes:
	base: Dict[str, Any] = {
		"device_id": DEVICE_ID,
		"patient_id": PATIENT_ID,
		"sequence_number": seq,
		"temperature": round(36.0 + random.random() * 2.0, 2),
		"temperature_valid": True,
		"ir_value": random.randint(1000, 5000),
		"red_value": random.randint(1000, 5000),
		"current_bpm": random.randint(50, 120),
		"stable_avg_bpm": round(60 + random.random() * 10, 1),
		"finger_status": random.choice(["ok", "missing", "low_signal"]),
		"padding": "",
	}

	# Compact JSON
	s = json.dumps(base, separators=(",", ":"))
	b = s.encode("utf-8")
	if len(b) >= target_size:
		# already larger than target; return as-is
		return b

	# Set padding to the exact number of ASCII characters needed
	needed = target_size - len(b)
	base["padding"] = "A" * needed
	s = json.dumps(base, separators=(",", ":"))
	b = s.encode("utf-8")

	# Adjust in rare off-by-one cases
	if len(b) != target_size:
		# Try small adjustments up or down
		diff = target_size - len(b)
		if diff > 0:
			base["padding"] += "A" * diff
		elif diff < 0:
			base["padding"] = base["padding"][: diff]
		s = json.dumps(base, separators=(",", ":"))
		b = s.encode("utf-8")

	return b


def benchmark(csv_path: Path | None = None):
	fw = SecureFramework()
	rows = []

	header = "CSV,Hybrid-ASCON-ChaCha20,PayloadBytes,AvgMs,MinMs,MaxMs,N/A,OutputBytes,SuccessRate"
	print(header)

	for size in PAYLOAD_SIZES:
		times_ms = []
		out_sizes = []
		successes = 0
		seq = 1

		for r in range(ROUNDS):
			plaintext = build_medical_payload(size, seq)
			try:
				t0 = time.perf_counter()
				out = fw.encrypt(
					DEVICE_ID,
					SECURE_TOPIC,
					plaintext,
					seq=seq,
					content_type=CONTENT_TYPE,
					patient_id=PATIENT_ID,
					critical=CRITICAL,
				)
				t1 = time.perf_counter()
				dt_ms = (t1 - t0) * 1000.0
				times_ms.append(dt_ms)
				out_sizes.append(len(out))
				successes += 1
			except Exception as e:
				# record failure by skipping time and size
				print(f"Encryption failed for size={size} seq={seq}: {e}")
			seq += 1

		if times_ms:
			avg_ms = statistics.mean(times_ms)
			min_ms = min(times_ms)
			max_ms = max(times_ms)
			avg_out = int(statistics.mean(out_sizes)) if out_sizes else 0
		else:
			avg_ms = min_ms = max_ms = 0.0
			avg_out = 0

		success_rate = successes / ROUNDS if ROUNDS > 0 else 0.0

		print(
			f"CSV,Hybrid-ASCON-ChaCha20,{size},{avg_ms:.6f},{min_ms:.6f},{max_ms:.6f},N/A,{avg_out},{success_rate:.2f}"
		)
		rows.append({
			"payload_bytes": size,
			"avg_ms": f"{avg_ms:.6f}",
			"min_ms": f"{min_ms:.6f}",
			"max_ms": f"{max_ms:.6f}",
			"output_bytes": avg_out,
			"success_rate": f"{success_rate:.2f}",
		})

	if csv_path is not None:
		csv_path.parent.mkdir(parents=True, exist_ok=True)
		with csv_path.open("w", newline="", encoding="utf-8") as handle:
			writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
			writer.writeheader()
			writer.writerows(rows)
		print(f"Host reference CSV written to {csv_path}")

	# Print run command
	print()
	print("Run command:")
	print("python benchmark_hybrid_reference.py")


if __name__ == "__main__":
	parser = argparse.ArgumentParser(description="Benchmark the host reference implementation; shared self-test vectors validate byte parity with the ESP32 firmware.")
	parser.add_argument(
		"--csv",
		nargs="?",
		const="evaluation/csv/hybrid_reference_results.csv",
		help="Write CSV (default with no value: evaluation/csv/hybrid_reference_results.csv).",
	)
	args = parser.parse_args()
	benchmark(Path(args.csv) if args.csv else None)
