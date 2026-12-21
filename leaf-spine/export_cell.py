# Paste this over the export cell in the FABRIC notebook.
# DATA_SPLIT and ARCHIVE_SUFFIX are set by the experiment script that was just run, from its
# RUN setting (e.g. RUN = "pairs_val" exports region_stats_val_leaf_spine_partial_loss_2pct_k2).
# After a kernel restart, set both by hand before exporting.
if 'DATA_SPLIT' not in globals() or 'ARCHIVE_SUFFIX' not in globals():
    raise RuntimeError('Run an experiment cell in this kernel (or set DATA_SPLIT and ARCHIVE_SUFFIX) before exporting.')
data_split = DATA_SPLIT
archive_path = f'region_stats_{data_split}_leaf_spine{ARCHIVE_SUFFIX}.tar.gz'
print('Exporting', archive_path)

vslice.analyzer.execute('tar -czf /tmp/region_stats.tar.gz -C /tmp metadata.json dt_90 jitter throughput deliver_i deliver_j dt_iqr matched_support node_support node_pkt_rate node_byte_rate node_max_gap output transition')
vslice.analyzer.download_file(archive_path, '/tmp/region_stats.tar.gz')
vslice.analyzer.execute('rm /tmp/region_stats.tar.gz')

if 'validate_region_stats_archive' not in globals():
    raise RuntimeError(
        'Run an experiment cell (partial loss, latency, complete fault, congestion, mild congestion or lossy link) before exporting.'
    )
validate_region_stats_archive(archive_path)
