import csv

from hardware_ready.hardware_estimator import generate_hardware_readiness
from tools.generate_defense_summary import generate_defense_summary
from tools.hospital_workload_sim import run_hospital_workload
from tools.scalability_stress import run_scalability_stress


def _row_count(path):
    with path.open("r", newline="", encoding="utf-8") as f:
        return sum(1 for _ in csv.DictReader(f))


def test_hardware_readiness_report_generation(tmp_path):
    paths = generate_hardware_readiness(
        out_dir=tmp_path,
        iterations=1,
        payload_sizes=[32],
        profiles=[
            {
                "target": "test-mcu",
                "cpu_mhz": 80,
                "ram_kb": 64,
                "active_current_ma": 20,
                "voltage_v": 3.3,
                "host_to_target_time_factor": 1.0,
            }
        ],
    )
    assert paths["csv"].exists()
    assert paths["report"].exists()
    assert _row_count(paths["csv"]) == 1
    assert "future" in paths["report"].read_text(encoding="utf-8").lower()


def test_hospital_workload_generation(tmp_path):
    paths = run_hospital_workload(out_dir=tmp_path, message_count=8, device_count=2, seed=7)
    assert paths["csv"].exists()
    assert _row_count(paths["csv"]) == 8
    assert paths["latency"].exists()
    assert paths["payload_size"].exists()
    assert paths["overhead_percent"].exists()
    assert paths["message_distribution"].exists()


def test_scalability_stress_csv_generation(tmp_path):
    paths = run_scalability_stress(
        out_dir=tmp_path,
        device_counts=[2],
        messages_per_device=2,
        payload_sizes=[32, 64],
        seed=9,
        unauthorized_rate=0.0,
    )
    assert paths["csv"].exists()
    assert _row_count(paths["csv"]) == 1
    assert paths["mean_latency"].exists()
    assert paths["p95_latency"].exists()
    assert paths["throughput"].exists()


def test_defense_summary_generation(tmp_path):
    run_hospital_workload(out_dir=tmp_path, message_count=4, device_count=2, seed=11)
    generate_hardware_readiness(
        out_dir=tmp_path,
        iterations=1,
        payload_sizes=[32],
        profiles=[
            {
                "target": "test-mcu",
                "cpu_mhz": 80,
                "ram_kb": 64,
                "active_current_ma": 20,
                "voltage_v": 3.3,
                "host_to_target_time_factor": 1.0,
            }
        ],
    )
    run_scalability_stress(
        out_dir=tmp_path,
        device_counts=[2],
        messages_per_device=1,
        payload_sizes=[32],
        seed=13,
        unauthorized_rate=0.0,
    )
    summary = generate_defense_summary(out_dir=tmp_path)
    text = summary.read_text(encoding="utf-8")
    assert "Real ESP32 / ARM Cortex-M deployment remains future work" in text
    assert "Scoped Baseline Comparison" in text
