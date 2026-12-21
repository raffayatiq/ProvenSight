# ProvenSight: Leaf-Spine

ProvenSight on a two-tier leaf-spine fabric.

![Leaf-spine topology](topology.svg)

The fabric has two spines (`r1`, `r2`) and four leaves (`r3`–`r6`), all BMv2 P4
software routers. Each leaf connects to both spines and to one receiver host
(`h1`–`h4`). A DPDK monitor sits on each of the 12 links (eight spine–leaf links
and four host links) and feeds provenance records into
[SPADE](https://github.com/ashish-gehani/SPADE). A region (segment) is the part
of a router between two monitored ports, which gives 24 regions: six per spine
and three per leaf. Monitors are the nodes of the graph and regions its edges.
Continuous ICMP traffic between the hosts, and from sources inside the spines,
covers all 24 regions.

## Repository Structure

```
├── data_collection_pipeline.ipynb   # FABRIC slice setup, monitors, SPADE, feature extraction, export
├── *_leaf_spine_fixed.py            # Fault-injection experiment, one script per fault type
├── export_cell.py                   # Export cell: archive name and split taken from the script
├── gnn_train_eval.ipynb             # GNN training and evaluation per fault type and on all types
├── gnn_paper_results.json           # Per-seed results of gnn_train_eval.ipynb
├── paper_data/                      # Released datasets (36 archives)
├── crease_monitor/                  # DPDK packet monitor, SPADE reader and reader check
├── transformers/                    # SPADE graph transformers (Java)
├── spade.storage.Quickstep.config   # SPADE Quickstep storage configuration
├── switches/                        # P4 switch programs
└── scripts/                         # Leaf-spine slice setup, topology spec, traffic and fault helpers
```

## Fault Types

| Fault type | Script | Fault | Single | Two concurrent |
|---|---|---|---|---|
| Partial loss | `partial_loss_leaf_spine_fixed.py` | 2% loss on every data port of a leaf | ✓ | ✓ |
| Latency | `latency_leaf_spine_fixed.py` | +2 ms on every data port of a leaf | ✓ | ✓ |
| Mild congestion | `mild_congestion_leaf_spine_fixed.py` | 1 ± 1 ms delay + 2% loss on every data port of a leaf | ✓ | ✓ |
| Complete router fault | `complete_fault_leaf_spine_fixed.py` | 100% loss on every data port of a leaf | ✓ | ✓ |
| Lossy link | `lossy_link_leaf_spine_fixed.py` | 5% loss on one port of an `r1`–leaf link (8 ports) | ✓ | — |
| Spine degradation | `spine_degradation_leaf_spine_fixed.py` | 5% loss on every leaf-facing port of one spine | ✓ | — |
| Destination blackhole | `dst_blackhole_leaf_spine_fixed.py` | 100% loss of packets to one host at one router (8 locations) | ✓ | — |
| Flow-selective loss | `flow_selective_loss_leaf_spine_fixed.py` | 20% loss of packets to one host at one router (8 locations) | ✓ | — |

Faults are injected with `tc netem`. The destination faults add a `prio` qdisc
with a `u32` filter on the destination subnet, so only packets to the faulty
host are affected; the scripts stop if the filter catches no packets.

For the router and destination faults, the label marks the faulty router's
regions that carry the affected traffic. For link packet loss, every region
that ends at the affected link's monitor on both routers the link connects is
labelled.

## Data

`paper_data/` holds one archive per fault type, concurrency and split:

```
region_stats_{train,val,test}_leaf_spine_{fault}[_k2].tar.gz
```

| `{fault}` | Fault type |
|---|---|
| `partial_loss_2pct` | Partial loss |
| `latency_2ms` | Latency |
| `congestion_mild` | Mild congestion |
| `complete_fault` | Complete router fault |
| `lossy_link_5pct` | Lossy link |
| `spine_loss_5pct` | Spine degradation |
| `dst_blackhole` | Destination blackhole |
| `flow_selective_loss_20pct` | Flow-selective loss |

`_k2` marks the runs with two concurrent faults. Each archive extracts to
per-timestep CSV files (5 s buckets) organized by feature, in the same format
as the mesh datasets (see [`../mesh/README.md`](../mesh/README.md#data)), plus
`transition/` (1 = a fault starts or ends inside the bucket) and `metadata.json`
with the discovered topology.

**Experiment protocol.** Each fault type has separate training, validation and
test runs. A run opens with a healthy period, and every fault is followed by a
healthy recovery period:

- validation and test runs: 60 s faults with 20 s recovery;
- training runs: 180 s faults for single router faults and spine degradation,
  120 s for concurrent pairs and 90 s for the fault types with eight locations,
  each with 30 s recovery. Training runs shuffle the fault order.

## Quick Start

### Training the GNN (local, no testbed required)

```bash
pip install torch numpy scikit-learn
jupyter notebook gnn_train_eval.ipynb
```

The notebook reads the archives in `paper_data/`, trains one GNN per fault type
(single and concurrent faults together) and one GNN on all fault types, and
reports test micro-F1 over the 24 regions as the mean ± s.d. over three seeds.
The GNN is the model of [`../mesh/gnn_train_eval.ipynb`](../mesh/gnn_train_eval.ipynb),
unchanged. It uses a CUDA or Apple MPS GPU when one is available.

| Fault type | Test F1 |
|---|---|
| Partial loss (2%) | 0.922 ± 0.019 |
| Latency (+2 ms) | 0.957 ± 0.004 |
| Mild congestion | 0.990 ± 0.005 |
| Complete router fault | 0.973 ± 0.001 |
| Lossy link (5%) | 0.957 ± 0.008 |
| Spine degradation (5%) | 0.988 ± 0.007 |
| Destination blackhole | 0.977 ± 0.001 |
| Flow-selective loss (20%) | 0.932 ± 0.014 |
| All fault types | 0.945 ± 0.005 |

### Reproducing the data collection (requires FABRIC testbed)

1. Open `data_collection_pipeline.ipynb` on FABRIC, set your email in the
   `(1) Set your email` cell and run the setup cells (slice, switches, monitors, SPADE transformers, fault-set
   generation).
2. For each run, edit only the `RUN` line at the top of the fault script, in
   this order:

   ```
   singles_test -> singles_val -> singles_train -> pairs_test -> pairs_val -> pairs_train
   ```

   Lossy link, spine degradation, destination blackhole and flow-selective loss
   have single faults only (`singles_*`).
3. Reset Quickstep, run the script's cell (`%run -i <script>.py`), then the
   wait, time-metadata, edge-feature, node-feature, labelling and export cells.
   The export cell takes the split and archive name from the script.

## Requirements

For **GNN training only** (no testbed):

- Python ≥ 3.8
- PyTorch
- NumPy
- scikit-learn

For **data collection** (FABRIC testbed):

- FABRIC account with sufficient resources for a 6-router + 4-host + 12-monitor slice
