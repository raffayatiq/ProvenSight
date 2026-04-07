# AstraNet

Graph-learning-based anomaly localization in programmable networks.

AstraNet monitors a network by collecting provenance at every link,
aggregates it into per-segment and per-node features over
configurable time windows, and trains a **graph neural network** to classify each
network segment as normal or anomalous.

![Testbed topology](topology.png)

The testbed is a 9-router P4-programmable mesh with two end-hosts (`h1`, `h2`).
Each link is instrumented with a dedicated DPDK-based monitoring node (omitted
from the diagram for clarity) that feeds provenance records into
[SPADE](https://github.com/ashish-gehani/SPADE).

## Repository Structure

```
├── data_collection_pipeline.ipynb   # Testbed orchestration, fault injection, feature extraction
├── gnn_train_eval.ipynb             # GNN training and per-k evaluation
├── data/                            # Released datasets (Δt = 1.0, 2.5, 5.0 s)
├── crease_monitor/                  # DPDK packet monitor and SPADE reader
├── transformers/                    # SPADE graph transformers (Java)
├── switches/                        # P4₁₆ switch programs and forwarding rules
└── scripts/                         # Slice setup, baseline tests, fault injection
```

## Data

Each `data/{Δt}/` directory contains three gzipped tarballs
(`region_stats_{train,val,test}.tar.gz`).  A tarball extracts to per-timestep
CSV files organized by feature:

| Directory | Shape | Description |
|---|---|---|
| `dt_90/` | E | 90th-percentile inter-packet delay per segment |
| `throughput/` | E | Throughput (bytes/s) |
| `jitter/` | E | Jitter |
| `deliver_i/`, `deliver_j/` | E | Delivery ratio at each segment endpoint |
| `dt_iqr/` | E | IQR of inter-packet delay |
| `matched_support/` | E | Fraction of packets with matched provenance |
| `node_support/` | N | Per-node provenance record count |
| `node_pkt_rate/` | N | Per-node packet rate |
| `node_byte_rate/` | N | Per-node byte rate |
| `node_max_gap/` | N | Maximum inter-packet gap per node |
| `output/` | E | Binary ground-truth labels (1 = anomalous) |

`metadata.json` (included in every tarball) encodes the discovered topology:
monitor IDs, segment-to-router mapping, and time-window parameters.

**Experiment protocol.**  Each run begins with a fault-free prefix (120 s for
training, 40 s for validation/test), followed by a fault-injection phase in
which each fault set is applied for the same duration.  The topology is reset
between fault sets to isolate their effects.  A sustained `h1 → h2` ping-flood
provides continuous background traffic.

## Quick Start

### Training the GNN (local, no testbed required)

The `gnn_train_eval.ipynb` notebook trains and evaluates the GNN model on
the released data.  No testbed access is needed.

```bash
pip install torch numpy scikit-learn
jupyter notebook gnn_train_eval.ipynb
```

Set `GRANULARITY` in the notebook to `"1.0"`, `"2.5"`, or `"5.0"` to select
the time-window resolution.  The notebook will locate the corresponding
tarballs, extract them, build the graph topology from `metadata.json`, train
the model, and report per-*k* F1/Precision/Recall on validation and test splits.

### Reproducing the data collection (requires FABRIC testbed)

The `data_collection_pipeline.ipynb` notebook orchestrates the full experiment
on a [FABRIC](https://fabric-testbed.net/) slice.  It requires:

1. A FABRIC account and a provisioned slice with the 9-router mesh topology.
2. [`fabrictestbed-extensions`](https://github.com/awolosewicz/fabrictestbed-extensions) cloned into the repo root.
3. SPADE installed on the analyzer node.

The notebook walks through testbed initialization, SPADE transformer upload,
segment discovery, fault-set generation with shortest-path deduplication, and
per-split (train/val/test) experiment execution, feature extraction, and data
download.

## Requirements

For **GNN training only** (no testbed):

- Python ≥ 3.8
- PyTorch
- NumPy
- scikit-learn

For **data collection** (FABRIC testbed):

- FABRIC account with sufficient resources for a 9-router + 2-host + 14-monitor slice
- [`fabrictestbed-extensions`](https://github.com/awolosewicz/fabrictestbed-extensions)
- SPADE with Quickstep storage backend
- DPDK (for `crease_monitor`)

## Citation

If you use this code or data, please cite:

```bibtex
@article{astranet2026,
  title     = {{AstraNet}: Graph-Learning-Based Anomaly Localization in Programmable Networks},
  author    = {TODO},
  year      = {2026},
}
```

## License

TODO
