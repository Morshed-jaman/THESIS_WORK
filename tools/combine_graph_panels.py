from __future__ import annotations

import argparse
import math
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.image as mpimg
import matplotlib.pyplot as plt


GraphItem = Tuple[str, str]

HOSPITAL_GRAPHS: Sequence[GraphItem] = (
    ("hospital_latency.png", "Latency"),
    ("hospital_payload_size.png", "Payload Size"),
    ("hospital_overhead_percent.png", "Overhead Percent"),
    ("hospital_message_distribution.png", "Message Distribution"),
)

SCALABILITY_GRAPHS: Sequence[GraphItem] = (
    ("scalability_mean_latency.png", "Mean Latency"),
    ("scalability_p95_latency.png", "P95 Latency"),
    ("scalability_throughput.png", "Throughput"),
    ("scalability_rejection_count.png", "Rejection Count"),
    ("scalability_message_loss_estimate.png", "Message Loss Estimate"),
)


def _missing_paths(graph_dir: Path, items: Iterable[GraphItem]) -> List[Path]:
    return [graph_dir / filename for filename, _ in items if not (graph_dir / filename).exists()]


def combine_panel(
    *,
    graph_dir: str | Path,
    output_path: str | Path,
    title: str,
    items: Sequence[GraphItem],
    columns: int,
) -> Path:
    graph_dir = Path(graph_dir)
    output_path = Path(output_path)
    missing = _missing_paths(graph_dir, items)
    if missing:
        missing_text = "\n".join(str(path) for path in missing)
        raise FileNotFoundError(f"Missing graph PNG(s):\n{missing_text}")

    rows = math.ceil(len(items) / columns)
    fig = plt.figure(figsize=(columns * 6.4, rows * 4.7))
    grid = fig.add_gridspec(rows, columns)
    axes_list = []
    full_rows, remainder = divmod(len(items), columns)
    for row in range(full_rows):
        for column in range(columns):
            axes_list.append(fig.add_subplot(grid[row, column]))
    if remainder:
        for column in range(remainder - 1):
            axes_list.append(fig.add_subplot(grid[full_rows, column]))
        axes_list.append(fig.add_subplot(grid[full_rows, remainder - 1 :]))

    fig.suptitle(title, fontsize=18, fontweight="bold")
    for ax, (filename, subtitle) in zip(axes_list, items):
        ax.imshow(mpimg.imread(graph_dir / filename))
        ax.set_title(subtitle, fontsize=12, fontweight="bold")
        ax.axis("off")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(output_path, dpi=200)
    plt.close(fig)
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--graph-dir", default="evaluation/graphs")
    args = parser.parse_args()

    graph_dir = Path(args.graph_dir)
    hospital_path = combine_panel(
        graph_dir=graph_dir,
        output_path=graph_dir / "hospital_all_graphs.png",
        title="Hospital Workload Graphs",
        items=HOSPITAL_GRAPHS,
        columns=2,
    )
    scalability_path = combine_panel(
        graph_dir=graph_dir,
        output_path=graph_dir / "scalability_all_graphs.png",
        title="Scalability Stress Graphs",
        items=SCALABILITY_GRAPHS,
        columns=2,
    )

    print(f"Hospital combined graph generated at {hospital_path}")
    print(f"Scalability combined graph generated at {scalability_path}")


if __name__ == "__main__":
    main()
