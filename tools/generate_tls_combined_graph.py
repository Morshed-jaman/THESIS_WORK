from __future__ import annotations

import argparse
import csv
from pathlib import Path
from typing import Dict, List

from tls_vs_hybrid_prototype_benchmark import HYBRID, TLS_HYBRID, plot_combined_tls_vs_hybrid


def read_rows(path: Path) -> List[Dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def any_hybrid_true(rows: List[Dict[str, str]], key: str) -> bool:
    return any(row["scheme"] in {HYBRID, TLS_HYBRID} and row.get(key, "").lower() == "true" for row in rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default="results/tls_vs_hybrid_prototype_results.csv")
    parser.add_argument("--out", default="results/tls_vs_hybrid_combined_performance_features.png")
    args = parser.parse_args()

    rows = read_rows(Path(args.csv))
    out_path = Path(args.out)
    plot_combined_tls_vs_hybrid(
        rows,
        out_path=out_path,
        replay_rejected=any_hybrid_true(rows, "replay_rejected"),
        tamper_rejected=any_hybrid_true(rows, "tamper_rejected"),
    )
    print(f"Combined TLS-vs-hybrid graph generated at {out_path}")


if __name__ == "__main__":
    main()
