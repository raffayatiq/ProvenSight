# ProvenSight

Graph-learning-based anomaly localization in programmable networks.

ProvenSight monitors a network by collecting provenance at every link,
aggregates it into per-segment and per-node features over
configurable time windows, and trains a **graph neural network** to classify each
network segment as normal or anomalous.

The repository holds two testbed deployments on [FABRIC](https://fabric-testbed.net/),
each with its data-collection pipeline, released datasets and GNN evaluation:

| Directory | Topology |
|---|---|
| [`mesh/`](mesh/) | 9-router P4 mesh with two end-hosts |
| [`leaf-spine/`](leaf-spine/) | 2x4 leaf-spine fabric (two spines, four leaves, four hosts) with eight fault types |

See the README in each directory for its structure, data and quick start.
