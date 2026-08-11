import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import argparse
import csv
import os
import time
from pathlib import Path

import matplotlib.pyplot as plt

from centralhub.hybrid.crypto import hybrid_encrypt, hybrid_decrypt

def time_once(fn):
    t0 = time.perf_counter()
    fn()
    return time.perf_counter() - t0

def ensure_out(out_dir: str) -> Path:
    out = Path(out_dir)
    (out / "csv").mkdir(parents=True, exist_ok=True)
    (out / "graphs").mkdir(parents=True, exist_ok=True)
    return out

def plot_xy(xs, ys, xlabel, ylabel, title, out_path: Path):
    plt.figure()
    plt.plot(xs, ys, marker="o")
    plt.xlabel(xlabel)
    plt.ylabel(ylabel)
    plt.title(title)
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="evaluation")
    ap.add_argument("--seed", type=int, default=123)
    ap.add_argument("--iters", type=int, default=200)
    args = ap.parse_args()

    out = ensure_out(args.out)

    payload_sizes = [32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]
    rows = []

    device="dev1"
    topic="thesis/bench"
    content_type="application/octet-stream"
    ts_fixed = 1700000000

    for n in payload_sizes:
        pt = os.urandom(n)
        seq=1

        def enc():
            nonlocal env
            env = hybrid_encrypt(device, topic, seq, pt, content_type=content_type, ts=ts_fixed)
        def dec():
            _ = hybrid_decrypt(env)

        env = None
        enc_times=[time_once(enc) for _ in range(args.iters)]
        dec_times=[time_once(dec) for _ in range(args.iters)]

        enc_avg = sum(enc_times)/len(enc_times)
        dec_avg = sum(dec_times)/len(dec_times)

        overhead = (16+16) + (12+16) + 32  # nonce/tag + nonce/tag + wrapped key
        overhead_pct = overhead / n * 100.0

        rows.append({
            "payload_bytes": n,
            "hybrid_enc_s": enc_avg,
            "hybrid_dec_s": dec_avg,
            "hybrid_enc_Bps": n / enc_avg,
            "hybrid_dec_Bps": n / dec_avg,
            "overhead_bytes": overhead,
            "overhead_percent": overhead_pct,
        })

    csv_path = out / "csv" / "bench_results.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    xs=[r["payload_bytes"] for r in rows]
    plot_xy(xs, [r["hybrid_enc_s"] for r in rows], "Payload (bytes)", "Time (s)", "Hybrid encrypt time vs payload", out/"graphs"/"time_vs_payload.png")
    plot_xy(xs, [r["overhead_bytes"] for r in rows], "Payload (bytes)", "Overhead (bytes)", "Hybrid overhead vs payload", out/"graphs"/"overhead_vs_payload.png")
    plot_xy(xs, [r["overhead_percent"] for r in rows], "Payload (bytes)", "Overhead (%)", "Hybrid overhead (%) vs payload", out/"graphs"/"overhead_percent_vs_payload.png")

    print("✓ bench_results.csv generated")
    print("✓ Graphs generated")
    print(f"✓ Benchmarks written to: {out/'csv'} and {out/'graphs'}")

if __name__ == "__main__":
    main()
