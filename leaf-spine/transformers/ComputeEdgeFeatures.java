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
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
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
 * Assumption: input graph is a REGION subgraph that contains packets for exactly two monitors i and j.
 *
 * Per bucket features written (one line appended per region invocation):
 *   - latency := dt_90  (computed from matched pkt_ids across the two monitors under TTL)
 *   - jitter  := stddev(dt) per bucket (same dt samples)
 *   - throughput := matched_bytes / bucket_seconds (bytes counted for matched pkt_ids)
 *   - deliver_i := matched_from_i / seen_i   (seen_i are pkt_ids observed at monitor i in this bucket)
 *   - deliver_j := matched_from_j / seen_j
 *   - dt_iqr := p75(dt) - p25(dt)
 *   - matched_support := log1p(#matched dt samples in bucket)
 *
 * Monitor ordering:
 *   monitor_i is the smaller numeric monitor_id, monitor_j is the larger.
 */
public class ComputeEdgeFeatures extends AbstractTransformer {
    private static final Logger logger = Logger.getLogger(ComputeEdgeFeatures.class.getName());

    // JSON metadata file produced by ComputeRegionsMetadata + ComputeTimeBucketsMetadata
    private static final String METADATA_JSON_FILE = "/tmp/metadata.json";

    // Existing outputs
    private static final String OUT_DT_90_DIR = "/tmp/dt_90";     // will store dt_90
    private static final String OUT_JITTER_DIR = "/tmp/jitter";       // stddev(dt)
    private static final String OUT_THROUGHPUT_DIR = "/tmp/throughput"; // matched bytes/sec

    // New outputs
    private static final String OUT_DELIVER_I_DIR = "/tmp/deliver_i";
    private static final String OUT_DELIVER_J_DIR = "/tmp/deliver_j";
    private static final String OUT_DT_IQR_DIR = "/tmp/dt_iqr";
    private static final String OUT_MATCHSUP_DIR = "/tmp/matched_support";

    private static final double PLACEHOLDER_LATENCY = 5.0; // sentinel for empty dt bucket
    private static final double PLACEHOLDER_JITTER = 0.0;
    private static final double PLACEHOLDER_THROUGHPUT = 0.0;

    private static final double TTL_MULTIPLIER = 2.0; // TTL = 2 * bucketSeconds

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
            Files.createDirectories(Paths.get(OUT_DT_90_DIR));
            Files.createDirectories(Paths.get(OUT_JITTER_DIR));
            Files.createDirectories(Paths.get(OUT_THROUGHPUT_DIR));

            Files.createDirectories(Paths.get(OUT_DELIVER_I_DIR));
            Files.createDirectories(Paths.get(OUT_DELIVER_J_DIR));
            Files.createDirectories(Paths.get(OUT_DT_IQR_DIR));
            Files.createDirectories(Paths.get(OUT_MATCHSUP_DIR));
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to create output directories", e);
        }

        TimeMetadata meta = loadTimeMetadata();
        if (meta == null) {
            logger.warning("ComputeEdgeFeatures: No valid time metadata found. Skipping feature computation.");
            return new Graph();
        }

        final int bucketCount = meta.bucketCount;
        final double minEpoch = meta.minEpoch;
        final double bucketSeconds = meta.timeGranularitySeconds;
        final double ttlSeconds = TTL_MULTIPLIER * bucketSeconds;

        // Determine the two monitor ids (deterministic ordering)
        TreeSet<Integer> mids = new TreeSet<>();
        for (AbstractEdge e : graph.edgeSet()) {
            if (isNeighborDiscovery(e)) continue;
            if (!"Used".equals(getAnnotationSafe(e, "type"))) continue;
            String midStr = getAnnotationSafe(e, "monitor_id");
            if (midStr == null) continue;
            try { mids.add(Integer.parseInt(midStr.trim())); }
            catch (NumberFormatException ignored) {}
        }

        if (mids.size() != 2) {
            logger.warning("ComputeEdgeFeatures: expected exactly 2 monitor_ids in region subgraph, found "
                    + mids.size() + " (" + mids + "). Skipping.");
            return new Graph();
        }

        final int monitorI = mids.first();
        final int monitorJ = mids.last();

        // Per-bucket: pkt_ids seen at each endpoint (for seen_i/seen_j and deliver_i/deliver_j)
        @SuppressWarnings("unchecked")
        Set<String>[] seenPktI = (Set<String>[]) new Set<?>[bucketCount];
        @SuppressWarnings("unchecked")
        Set<String>[] seenPktJ = (Set<String>[]) new Set<?>[bucketCount];

        for (int b = 0; b < bucketCount; b++) {
            seenPktI[b] = new HashSet<>();
            seenPktJ[b] = new HashSet<>();
        }

        // Global earliest epoch per pkt_id per endpoint (for dt + TTL matching)
        Map<String, Double> globalI = new HashMap<>();
        Map<String, Double> globalJ = new HashMap<>();

        // Global max packet size per pkt_id (robust to duplicates)
        Map<String, Double> globalSize = new HashMap<>();

        // Pass over edges: fill seen sets, global earliest times, global sizes
        for (AbstractEdge edge : graph.edgeSet()) {
            if (isNeighborDiscovery(edge)) continue;
            String edgeType = getAnnotationSafe(edge, "type");
            if (!"Used".equals(edgeType)) continue;

            String pktId = getAnnotationSafe(edge, "pkt_id");
            if (pktId == null || pktId.isEmpty()) continue;

            String midStr = getAnnotationSafe(edge, "monitor_id");
            if (midStr == null || midStr.isEmpty()) continue;

            int mid;
            try { mid = Integer.parseInt(midStr.trim()); }
            catch (NumberFormatException nfe) { continue; }

            if (mid != monitorI && mid != monitorJ) continue;

            double t = parseDoubleSafe(getAnnotationSafe(edge, "epoch"), Double.NaN);
            if (Double.isNaN(t)) continue;

            int b = (int) Math.floor((t - minEpoch) / bucketSeconds);
            if (b < 0) b = 0;
            else if (b >= bucketCount) b = bucketCount - 1;

            if (mid == monitorI) {
                seenPktI[b].add(pktId);

                Double prev = globalI.get(pktId);
                if (prev == null || t < prev) globalI.put(pktId, t);
            } else {
                seenPktJ[b].add(pktId);

                Double prev = globalJ.get(pktId);
                if (prev == null || t < prev) globalJ.put(pktId, t);
            }

            // size
            double bytes = parseDoubleSafe(getAnnotationSafe(edge, "size"), 0.0);
            Double prevSz = globalSize.get(pktId);
            if (prevSz == null || bytes > prevSz) {
                globalSize.put(pktId, bytes);
            }
        }

        // Per-bucket dt samples and aggregates
        @SuppressWarnings("unchecked")
        List<Double>[] dtPerBucket = (List<Double>[]) new List<?>[bucketCount];

        double[] dtSum = new double[bucketCount];
        double[] dtSumSquares = new double[bucketCount];
        int[] dtCount = new int[bucketCount];

        int[] matchedForDt = new int[bucketCount];          // for matched_support
        double[] matchedBytesPerBucket = new double[bucketCount]; // for throughput

        for (int b = 0; b < bucketCount; b++) {
            dtPerBucket[b] = new ArrayList<>();
        }

        // Build dt samples from pkt_ids that exist at both endpoints (use earliest times)
        for (Map.Entry<String, Double> ent : globalI.entrySet()) {
            String pktId = ent.getKey();
            Double tI = ent.getValue();
            Double tJ = globalJ.get(pktId);
            if (tJ == null) continue;

            double dt = Math.abs(tI - tJ);
            if (dt > ttlSeconds) continue;

            // bucket by start time (min endpoint time), consistent with earlier approach
            double start = Math.min(tI, tJ);
            int b = (int) Math.floor((start - minEpoch) / bucketSeconds);
            if (b < 0) b = 0;
            else if (b >= bucketCount) b = bucketCount - 1;

            dtPerBucket[b].add(dt);
            dtSum[b] += dt;
            dtSumSquares[b] += dt * dt;
            dtCount[b] += 1;

            matchedForDt[b] += 1;

            Double sz = globalSize.get(pktId);
            if (sz != null) matchedBytesPerBucket[b] += sz;
        }

        // deliver counts per bucket (endpoint-local: pkts seen in bucket that match other endpoint within TTL)
        int[] seenI = new int[bucketCount];
        int[] seenJ = new int[bucketCount];
        int[] matchedFromI = new int[bucketCount];
        int[] matchedFromJ = new int[bucketCount];

        for (int b = 0; b < bucketCount; b++) {
            seenI[b] = seenPktI[b].size();
            seenJ[b] = seenPktJ[b].size();

            if (seenI[b] > 0) {
                for (String pktId : seenPktI[b]) {
                    Double tI = globalI.get(pktId);
                    Double tJ = globalJ.get(pktId);
                    if (tI == null || tJ == null) continue;
                    if (Math.abs(tI - tJ) <= ttlSeconds) matchedFromI[b] += 1;
                }
            }
            if (seenJ[b] > 0) {
                for (String pktId : seenPktJ[b]) {
                    Double tI = globalI.get(pktId);
                    Double tJ = globalJ.get(pktId);
                    if (tI == null || tJ == null) continue;
                    if (Math.abs(tI - tJ) <= ttlSeconds) matchedFromJ[b] += 1;
                }
            }
        }

        // Write per-bucket features (append one line per region invocation)
        for (int b = 0; b < bucketCount; b++) {
            // latency := dt_90
            double dt90 = computeQuantile(dtPerBucket[b], 0.95, PLACEHOLDER_LATENCY);

            // jitter := stddev(dt) (same dt samples)
            double jitterFeature;
            if (dtCount[b] > 1) {
                double mean = dtSum[b] / dtCount[b];
                double meanSq = dtSumSquares[b] / dtCount[b];
                double variance = meanSq - (mean * mean);
                if (variance < 0.0) variance = 0.0;
                jitterFeature = Math.sqrt(variance);
            } else {
                jitterFeature = PLACEHOLDER_JITTER;
            }

            // throughput := matched bytes per second
            double throughputFeature = (matchedBytesPerBucket[b] > 0.0 && bucketSeconds > 0.0)
                    ? (matchedBytesPerBucket[b] / bucketSeconds)
                    : PLACEHOLDER_THROUGHPUT;

            // deliver ratios
            double deliverI = (seenI[b] > 0) ? ((double) matchedFromI[b] / ((double) seenI[b])) : 0.0;
            double deliverJ = (seenJ[b] > 0) ? ((double) matchedFromJ[b] / ((double) seenJ[b])) : 0.0;

            // dt spread + support
            double dtIqr = computeIQR(dtPerBucket[b], PLACEHOLDER_JITTER);
            double matchedSupport = Math.log1p((double) matchedForDt[b]);

            try {
                // keep same filenames for latency/jitter/throughput
                appendValue(OUT_DT_90_DIR + "/" + b + "_dt_90.csv", dt90);
                appendValue(OUT_JITTER_DIR + "/" + b + "_jitter.csv", jitterFeature);
                appendValue(OUT_THROUGHPUT_DIR + "/" + b + "_throughput.csv", throughputFeature);

                // new outputs
                appendValue(OUT_DELIVER_I_DIR + "/" + b + "_deliver_i.csv", deliverI);
                appendValue(OUT_DELIVER_J_DIR + "/" + b + "_deliver_j.csv", deliverJ);
                appendValue(OUT_DT_IQR_DIR + "/" + b + "_dt_iqr.csv", dtIqr);
                appendValue(OUT_MATCHSUP_DIR + "/" + b + "_matched_support.csv", matchedSupport);
            } catch (IOException e) {
                logger.log(Level.SEVERE, "Failed to append bucket " + b + " features to CSV files", e);
            }
        }

        logger.info("ComputeEdgeFeatures complete for region monitors " + monitorI + "-" + monitorJ);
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

    private static double parseDoubleSafe(String s, double defaultVal) {
        if (s == null || s.isEmpty()) return defaultVal;
        try { return Double.parseDouble(s.trim()); }
        catch (NumberFormatException e) { return defaultVal; }
    }

    private static void appendValue(String path, double value) throws IOException {
        try (PrintWriter out = new PrintWriter(new FileWriter(path, true))) {
            out.println(value);
        }
    }

    private static double computeQuantile(List<Double> values, double q, double placeholderIfEmpty) {
        if (values == null || values.isEmpty()) return placeholderIfEmpty;

        List<Double> sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        int n = sorted.size();
        if (n == 1) return sorted.get(0);

        if (q < 0.0) q = 0.0;
        if (q > 1.0) q = 1.0;

        int idx = (int) Math.floor(q * (n - 1));
        if (idx < 0) idx = 0;
        if (idx >= n) idx = n - 1;
        return sorted.get(idx);
    }

    private static double computeIQR(List<Double> values, double placeholderIfEmpty) {
        if (values == null || values.isEmpty()) return placeholderIfEmpty;
        double p75 = computeQuantile(values, 0.75, placeholderIfEmpty);
        double p25 = computeQuantile(values, 0.25, placeholderIfEmpty);
        double iqr = p75 - p25;
        return (iqr < 0.0) ? 0.0 : iqr;
    }

    private TimeMetadata loadTimeMetadata() {
        try {
            if (!Files.exists(Paths.get(METADATA_JSON_FILE))) {
                logger.warning("Time metadata file not found: " + METADATA_JSON_FILE);
                return null;
            }
            String json = new String(Files.readAllBytes(Paths.get(METADATA_JSON_FILE)), StandardCharsets.UTF_8);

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
            try { return Double.parseDouble(matcher.group(1)); }
            catch (NumberFormatException e) { return null; }
        }
        return null;
    }
}
