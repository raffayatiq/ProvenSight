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
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 GNU General Public License for more details.

 You should have received a copy of the GNU General Public License
 along with this program. If not, see <http://www.gnu.org/licenses/>.
 --------------------------------------------------------------------------------
 */

package spade.transformer;

import java.util.LinkedHashSet;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.util.List;
import java.util.ArrayList;

import java.io.File;
import java.io.IOException;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.nio.file.StandardCopyOption;

import spade.core.AbstractTransformer;
import spade.core.Graph;

public class ComputeOutputs extends AbstractTransformer {

    private static final Logger logger = Logger.getLogger(ComputeOutputs.class.getName());

    // JSON metadata file produced by ComputeSegmentsMetadata + ComputeTimeBucketsMetadata
    private static final String METADATA_JSON_FILE = "/tmp/metadata.json";

    // Directory containing the *_output.csv files
    private static final String INPUT_DIR = "/tmp";

    // Root directory where bucketed files will be placed
    private static final String OUTPUT_ROOT_DIR = "/tmp/output";

    private static class TimeMetadata {
        double timeGranularitySeconds;
        double minEpoch;
        double maxEpoch;
        int bucketCount;
    }

    @Override
    public LinkedHashSet<ArgumentName> getArgumentNames() {
        // No arguments for now; paths are configured via constants above.
        return new LinkedHashSet<ArgumentName>();
    }

    @Override
    public Graph transform(Graph graph, ExecutionContext context) {
        TimeMetadata meta = loadTimeMetadata();
        if (meta == null) {
            logger.warning("ComputeOutputs: No valid time metadata found. Skipping bucketing.");
            return graph;
        }

        double timeGranularitySeconds = meta.timeGranularitySeconds;
        double minEpoch = meta.minEpoch;
        double maxEpoch = meta.maxEpoch;
        int bucketCount = meta.bucketCount;

        logger.info("ComputeOutputs using metadata: timeGranularitySeconds="
                + timeGranularitySeconds
                + ", minEpoch=" + minEpoch
                + ", maxEpoch=" + maxEpoch
                + ", bucketCount=" + bucketCount);

        // Ensure root output directory exists
        try {
            Files.createDirectories(Paths.get(OUTPUT_ROOT_DIR));
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to create output root directory: " + OUTPUT_ROOT_DIR, e);
            return graph;
        }

        File inputDir = new File(INPUT_DIR);
        if (!inputDir.isDirectory()) {
            logger.severe("ComputeOutputs: INPUT_DIR is not a directory: " + INPUT_DIR);
            return graph;
        }

        File[] files = inputDir.listFiles((dir, name) -> name.endsWith("_output.csv"));
        if (files == null || files.length == 0) {
            logger.warning("ComputeOutputs: No *_output.csv files found in " + INPUT_DIR);
            return graph;
        }

        // --- First, collect all CSVs and their epochs ---
        List<File> csvFiles = new ArrayList<>();
        List<Double> csvEpochs = new ArrayList<>();

        for (File csv : files) {
            String name = csv.getName();
            int underscoreIndex = name.indexOf('_');
            if (underscoreIndex <= 0) {
                logger.warning("ComputeOutputs: Skipping file without numeric epoch prefix: " + name);
                continue;
            }

            String epochStr = name.substring(0, underscoreIndex);
            double epochSeconds = parseDoubleSafe(epochStr, Double.NaN);
            if (Double.isNaN(epochSeconds)) {
                logger.warning("ComputeOutputs: Skipping file with non-numeric epoch prefix: " + name);
                continue;
            }

            csvFiles.add(csv);
            csvEpochs.add(epochSeconds);
        }

        if (csvFiles.isEmpty()) {
            logger.warning("ComputeOutputs: No valid *_output.csv files with numeric epoch prefix.");
            return graph;
        }

        // --- For each bucket, pick the latest CSV epoch <= bucketTime ---
        for (int bucketIndex = 0; bucketIndex < bucketCount; bucketIndex++) {
            // Bucket reference time: start of the bucket
            double bucketTime = minEpoch + bucketIndex * timeGranularitySeconds;

            double bestEpoch = Double.NEGATIVE_INFINITY;
            int bestIdx = -1;

            // Prefer the latest CSV whose epoch is <= bucketTime
            for (int i = 0; i < csvFiles.size(); i++) {
                double epoch = csvEpochs.get(i);
                if (epoch <= bucketTime && epoch > bestEpoch) {
                    bestEpoch = epoch;
                    bestIdx = i;
                }
            }

            // Fallback: if nothing is <= bucketTime, use the earliest CSV overall
            if (bestIdx == -1) {
                double earliestEpoch = Double.POSITIVE_INFINITY;
                int earliestIdx = -1;
                for (int i = 0; i < csvFiles.size(); i++) {
                    double epoch = csvEpochs.get(i);
                    if (epoch < earliestEpoch) {
                        earliestEpoch = epoch;
                        earliestIdx = i;
                    }
                }
                bestIdx = earliestIdx;
                bestEpoch = (bestIdx >= 0) ? csvEpochs.get(bestIdx) : Double.NaN;
                logger.warning("ComputeOutputs: No CSV with epoch <= bucketTime (" + bucketTime
                        + ") for bucket " + bucketIndex + ". Falling back to earliest CSV epoch="
                        + bestEpoch);
            }

            if (bestIdx < 0) {
                // Extremely unlikely if we had at least one valid CSV
                logger.warning("ComputeOutputs: Could not select CSV for bucket " + bucketIndex);
                continue;
            }

            File bestFile = csvFiles.get(bestIdx);

            Path sourcePath = bestFile.toPath();
            Path targetPath = Paths.get(OUTPUT_ROOT_DIR, bucketIndex + "_output.csv");

            try {
                Files.copy(sourcePath, targetPath, StandardCopyOption.REPLACE_EXISTING);
                logger.info("ComputeOutputs: Bucket " + bucketIndex
                        + " (time=" + bucketTime + ") assigned file "
                        + bestFile.getName() + " (epoch=" + bestEpoch + ") -> "
                        + targetPath.toString());
            } catch (IOException copyEx) {
                logger.log(Level.WARNING,
                        "ComputeOutputs: Failed to copy file to bucket output: " + targetPath, copyEx);
            }
        }

        // Do not modify the provenance graph; just pass it through.
        return graph;
    }

    // ---------- helpers (copied from ComputeFeatures) ----------

    private TimeMetadata loadTimeMetadata() {
        try {
            if (!Files.exists(Paths.get(METADATA_JSON_FILE))) {
                logger.warning("ComputeOutputs: Time metadata file not found: " + METADATA_JSON_FILE);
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
                logger.warning("ComputeOutputs: Incomplete time_metadata in " + METADATA_JSON_FILE);
                return null;
            }

            meta.timeGranularitySeconds = g;
            meta.minEpoch = minE;
            meta.maxEpoch = maxE;
            meta.bucketCount = buckets.intValue();

            if (meta.bucketCount <= 0) {
                logger.warning("ComputeOutputs: Invalid bucketCount in metadata: " + meta.bucketCount);
                return null;
            }

            logger.info("ComputeOutputs parsed metadata: timeGranularitySeconds="
                    + meta.timeGranularitySeconds
                    + ", minEpoch=" + meta.minEpoch
                    + ", maxEpoch=" + meta.maxEpoch
                    + ", bucketCount=" + meta.bucketCount);

            return meta;
        } catch (IOException e) {
            logger.log(Level.SEVERE,
                    "ComputeOutputs: Failed to read time metadata JSON from " + METADATA_JSON_FILE, e);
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

    private static double parseDoubleSafe(String s, double defaultVal) {
        if (s == null || s.isEmpty()) {
            return defaultVal;
        }
        try {
            return Double.parseDouble(s.trim());
        } catch (NumberFormatException e) {
            return defaultVal;
        }
    }
}
