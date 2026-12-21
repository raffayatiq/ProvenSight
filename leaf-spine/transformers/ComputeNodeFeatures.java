/*
 --------------------------------------------------------------------------------
 SPADE - Support for Provenance Auditing in Distributed Environments.
 Copyright (C) 2015 SRI International

 This program is free software: you can redistribute it and/or
 modify it under the terms of the GNU General Public License as
 published by the Free Software Foundation, either version 3 of the
 License, or (at your option) any later version.

 This program is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 General Public License for more details.

 You should have received a copy of the GNU General Public License
 along with this program. If not, see <http://www.gnu.org/licenses/>.
 --------------------------------------------------------------------------------
 */
package spade.transformer;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Collections;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

import java.io.PrintWriter;
import java.io.FileWriter;
import java.io.IOException;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;

import spade.core.AbstractEdge;
import spade.core.AbstractTransformer;
import spade.core.Graph;

/**
 * Node-level (monitor-level) features from a graph that contains packets for a SINGLE monitor_id.
 *
 * Per time bucket:
 *   seen_m         = # unique pkt_id at this monitor in bucket
 *   node_support_m = log1p(seen_m)
 *   pkt_rate_m     = seen_m / bucketSeconds
 *   byte_rate_m    = sum(size per unique pkt_id) / bucketSeconds
 *   max_gap_m      = max inter-arrival gap within the bucket (including bucket boundaries)
 *
 * Output (append ONE line per transformer invocation; line index corresponds to the monitor):
 *   /tmp/node_support/<b>_node_support.csv
 *   /tmp/node_pkt_rate/<b>_node_pkt_rate.csv
 *   /tmp/node_byte_rate/<b>_node_byte_rate.csv
 *   /tmp/node_max_gap/<b>_node_max_gap.csv
 */
public class ComputeNodeFeatures extends AbstractTransformer {
    private static final Logger logger = Logger.getLogger(ComputeNodeFeatures.class.getName());

    private static final String METADATA_JSON_FILE = "/tmp/metadata.json";

    private static final String OUT_NODE_SUPPORT_DIR = "/tmp/node_support";
    private static final String OUT_NODE_PKT_RATE_DIR = "/tmp/node_pkt_rate";
    private static final String OUT_NODE_BYTE_RATE_DIR = "/tmp/node_byte_rate";
    private static final String OUT_NODE_MAX_GAP_DIR = "/tmp/node_max_gap";

    private static class TimeMetadata {
        double timeGranularitySeconds;
        double minEpoch;
        double maxEpoch;
        int bucketCount;
    }

    @Override
    public Graph transform(Graph graph) {
        // Ensure output directories exist
        try {
            Files.createDirectories(Paths.get(OUT_NODE_SUPPORT_DIR));
            Files.createDirectories(Paths.get(OUT_NODE_PKT_RATE_DIR));
            Files.createDirectories(Paths.get(OUT_NODE_BYTE_RATE_DIR));
            Files.createDirectories(Paths.get(OUT_NODE_MAX_GAP_DIR));
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to create node feature output directories", e);
        }

        TimeMetadata meta = loadTimeMetadata();
        if (meta == null) {
            logger.warning("ComputeNodeFeatures: No valid time metadata found. Skipping node feature computation.");
            return new Graph();
        }

        final int bucketCount = meta.bucketCount;
        final double minEpoch = meta.minEpoch;
        final double bucketSeconds = meta.timeGranularitySeconds;

        // Per-bucket: pkt_id -> earliest epoch (avoid duplicate pkt_id skewing gaps)
        @SuppressWarnings("unchecked")
        Map<String, Double>[] pktToEarliestEpoch = (Map<String, Double>[]) new Map<?, ?>[bucketCount];
        @SuppressWarnings("unchecked")
        Map<String, Double>[] pktToSizeBytes = (Map<String, Double>[]) new Map<?, ?>[bucketCount];

        for (int b = 0; b < bucketCount; b++) {
            pktToEarliestEpoch[b] = new HashMap<>();
            pktToSizeBytes[b] = new HashMap<>();
        }

        // Optional sanity: ensure single monitor_id
        String monitorIdSeen = null;

        for (AbstractEdge edge : graph.edgeSet()) {
            if (isNeighborDiscovery(edge)) continue;
            String edgeType = getAnnotationSafe(edge, "type");
            if (!"Used".equals(edgeType)) {
                continue;
            }

            String monitorId = getAnnotationSafe(edge, "monitor_id");
            if (monitorId == null || monitorId.isEmpty()) {
                continue;
            }
            monitorId = monitorId.trim();
            if (monitorIdSeen == null) {
                monitorIdSeen = monitorId;
            } else if (!monitorIdSeen.equals(monitorId)) {
                logger.warning("ComputeNodeFeatures: Graph appears to contain multiple monitor_id values: "
                        + monitorIdSeen + " and " + monitorId + ". Proceeding anyway (features will mix).");
            }

            String pktId = getAnnotationSafe(edge, "pkt_id");
            if (pktId == null || pktId.isEmpty()) {
                continue;
            }

            double t = parseDoubleSafe(getAnnotationSafe(edge, "epoch"), Double.NaN);
            if (Double.isNaN(t)) {
                continue;
            }

            int b = (int) Math.floor((t - minEpoch) / bucketSeconds);
            if (b < 0) b = 0;
            else if (b >= bucketCount) b = bucketCount - 1;

            Double prevT = pktToEarliestEpoch[b].get(pktId);
            if (prevT == null || t < prevT) {
                pktToEarliestEpoch[b].put(pktId, t);
            }

            String sizeStr = getAnnotationSafe(edge, "size");
            double bytes = parseDoubleSafe(sizeStr, 0.0);
            Double prevBytes = pktToSizeBytes[b].get(pktId);
            if (prevBytes == null || bytes > prevBytes) {
                pktToSizeBytes[b].put(pktId, bytes);
            }
        }

        if (monitorIdSeen != null) {
            logger.info("ComputeNodeFeatures: computing node features for monitor_id=" + monitorIdSeen);
        }

        // Append ONE value per bucket (one transformer invocation == one monitor line)
        for (int b = 0; b < bucketCount; b++) {
            int seen = pktToEarliestEpoch[b].size();

            double nodeSupport = Math.log1p((double) seen);
            double pktRate = (bucketSeconds > 0.0) ? ((double) seen / bucketSeconds) : 0.0;

            double byteSum = 0.0;
            for (double sz : pktToSizeBytes[b].values()) {
                byteSum += sz;
            }
            double byteRate = (bucketSeconds > 0.0) ? (byteSum / bucketSeconds) : 0.0;

            double bucketStart = minEpoch + (b * bucketSeconds);
            double bucketEnd = bucketStart + bucketSeconds;
            double maxGap = computeMaxGapIncludingBoundaries(pktToEarliestEpoch[b], bucketStart, bucketEnd);

            try {
                appendValue(Paths.get(OUT_NODE_SUPPORT_DIR, b + "_node_support.csv").toString(), nodeSupport);
                appendValue(Paths.get(OUT_NODE_PKT_RATE_DIR, b + "_node_pkt_rate.csv").toString(), pktRate);
                appendValue(Paths.get(OUT_NODE_BYTE_RATE_DIR, b + "_node_byte_rate.csv").toString(), byteRate);
                appendValue(Paths.get(OUT_NODE_MAX_GAP_DIR, b + "_node_max_gap.csv").toString(), maxGap);
            } catch (IOException e) {
                logger.log(Level.SEVERE, "Failed to append node features for bucket=" + b, e);
            }
        }

        // Results are written to files under /tmp. Return an empty graph so SPADE does not
        // write the whole input graph back into storage after the transform.
        return new Graph();
    }

    /**
     * True for ICMPv6 neighbor-discovery packets (types 133-137). Same test as
     * NewEliminateIPv6ND, so this transformer skips them itself instead of needing a
     * separate NewEliminateIPv6ND transform (and its full export/write-back) first.
     */
    private static boolean isNeighborDiscovery(AbstractEdge edge) {
        String icmpType = getAnnotationSafe(edge, "icmp_type");
        if (icmpType == null || icmpType.isEmpty()) {
            return false;
        }
        try {
            int type = Integer.parseInt(icmpType.trim());
            return type >= 133 && type <= 137;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    // ---------- helpers ----------

    private static double computeMaxGapIncludingBoundaries(Map<String, Double> pktToEpoch,
                                                          double bucketStart, double bucketEnd) {
        if (pktToEpoch == null || pktToEpoch.isEmpty()) {
            return Math.max(0.0, bucketEnd - bucketStart);
        }

        List<Double> times = new ArrayList<>(pktToEpoch.values());
        Collections.sort(times);

        double maxGap = 0.0;

        maxGap = Math.max(maxGap, times.get(0) - bucketStart);

        for (int i = 1; i < times.size(); i++) {
            double gap = times.get(i) - times.get(i - 1);
            if (gap > maxGap) maxGap = gap;
        }

        maxGap = Math.max(maxGap, bucketEnd - times.get(times.size() - 1));

        if (maxGap < 0.0) maxGap = 0.0;
        return maxGap;
    }

    private static double parseDoubleSafe(String s, double defaultVal) {
        if (s == null || s.isEmpty()) return defaultVal;
        try {
            return Double.parseDouble(s.trim());
        } catch (NumberFormatException e) {
            return defaultVal;
        }
    }

    private static void appendValue(String path, double value) throws IOException {
        try (PrintWriter out = new PrintWriter(new FileWriter(path, true))) {
            out.println(value);
        }
    }

    private TimeMetadata loadTimeMetadata() {
        try {
            if (!Files.exists(Paths.get(METADATA_JSON_FILE))) {
                logger.warning("Time metadata file not found: " + METADATA_JSON_FILE);
                return null;
            }
            String json = new String(Files.readAllBytes(Paths.get(METADATA_JSON_FILE)),
                    StandardCharsets.UTF_8);

            TimeMetadata meta = new TimeMetadata();
            Double g = extractJsonNumber(json, "timeGranularitySeconds");
            Double minE = extractJsonNumber(json, "minEpoch");
            Double maxE = extractJsonNumber(json, "maxEpoch");
            Double buckets = extractJsonNumber(json, "bucketCount");

            if (g == null || minE == null || maxE == null || buckets == null) {
                logger.warning("Incomplete time_metadata in " + METADATA_JSON_FILE);
                return null;
            }

            meta.timeGranularitySeconds = g;
            meta.minEpoch = minE;
            meta.maxEpoch = maxE;
            meta.bucketCount = buckets.intValue();

            if (meta.bucketCount <= 0) {
                logger.warning("Invalid bucketCount in metadata: " + meta.bucketCount);
                return null;
            }

            logger.info("Parsed metadata: timeGranularitySeconds=" + meta.timeGranularitySeconds
                    + ", minEpoch=" + meta.minEpoch
                    + ", maxEpoch=" + meta.maxEpoch
                    + ", bucketCount=" + meta.bucketCount);

            return meta;
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to read time metadata JSON from " + METADATA_JSON_FILE, e);
            return null;
        }
    }

    private static Double extractJsonNumber(String json, String key) {
        String patternStr = "\"" + key + "\"\\s*:\\s*([-+]?\\d*\\.?\\d+(?:[eE][-+]?\\d+)?)";
        Pattern pattern = Pattern.compile(patternStr);
        Matcher matcher = pattern.matcher(json);
        if (matcher.find()) {
            try {
                return Double.parseDouble(matcher.group(1));
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }
}
