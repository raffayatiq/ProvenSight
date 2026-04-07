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

import java.util.LinkedHashSet;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

import java.io.IOException;
import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;

import spade.core.AbstractEdge;
import spade.core.AbstractTransformer;
import spade.core.Graph;

public class ComputeTimeMetadata extends AbstractTransformer {
    private static final Logger logger = Logger.getLogger(ComputeTimeMetadata.class.getName());
    Double timeGranularitySeconds;

    // Must match the JSON file used by ComputeSegments
    private static final String METADATA_JSON_FILE = "/tmp/metadata.json";

    @Override
    public LinkedHashSet<ArgumentName> getArgumentNames() {
        return new LinkedHashSet<ArgumentName>();
    }

    public boolean initialize(String arguments) {
        timeGranularitySeconds = Double.parseDouble(arguments);
        return true;
    }

    @Override
    public Graph transform(Graph graph, ExecutionContext context) {
        // Scan edges to find minEpoch and maxEpoch
        double minEpoch = Double.POSITIVE_INFINITY;
        double maxEpoch = Double.NEGATIVE_INFINITY;
        boolean foundEpoch = false;

        for (AbstractEdge edge : graph.edgeSet()) {
            String epochStr = null;
            try {
                epochStr = edge.getAnnotation("epoch");
            } catch (Exception e) {
                // Ignore malformed annotations, keep going
                logger.warning("Ignoring malformed annotation.");
            }
            if (epochStr == null || epochStr.isEmpty()) {
                continue;
            }

            try {
                double epoch = Double.parseDouble(epochStr);
                if (epoch < minEpoch) {
                    minEpoch = epoch;
                }
                if (epoch > maxEpoch) {
                    maxEpoch = epoch;
                }
                foundEpoch = true;
            } catch (NumberFormatException e) {
                logger.log(Level.FINE, "Skipping non-numeric epoch: " + epochStr, e);
            }
        }

        if (!foundEpoch) {
            logger.warning("ComputeTimeMetadata: No epoch annotations found in graph; skipping time metadata.");
            return graph;
        }

        if (maxEpoch < minEpoch) {
            logger.warning("ComputeTimeMetadata: maxEpoch < minEpoch; something is wrong. Skipping time metadata.");
            return graph;
        }

        // 3. Compute bucketCount
        double totalSpan = maxEpoch - minEpoch;
        int bucketCount = Math.max(1, (int) Math.ceil(totalSpan / timeGranularitySeconds));

        logger.info("ComputeTimeMetadata: minEpoch=" + minEpoch
                + ", maxEpoch=" + maxEpoch
                + ", totalSpan=" + totalSpan
                + ", timeGranularitySeconds=" + timeGranularitySeconds
                + ", bucketCount=" + bucketCount);

        // 4. Merge time metadata into the shared JSON metadata file
        writeTimeMetadataJson(
                METADATA_JSON_FILE,
                timeGranularitySeconds,
                minEpoch,
                maxEpoch,
                bucketCount
        );

        return graph;
    }

    private void writeTimeMetadataJson(
            String jsonFile,
            double timeGranularitySeconds,
            double minEpoch,
            double maxEpoch,
            int bucketCount
    ) {
        String existingJson = null;
        try {
            if (Files.exists(Paths.get(jsonFile))) {
                existingJson = new String(Files.readAllBytes(Paths.get(jsonFile)), StandardCharsets.UTF_8);
            }
        } catch (IOException e) {
            logger.log(Level.WARNING, "Failed to read existing metadata JSON from " + jsonFile, e);
        }

        StringBuilder sb = new StringBuilder();
        String indent = "  ";

        if (existingJson != null && !existingJson.trim().isEmpty()) {
            // We assume existing JSON looks like:
            // {
            //   "segments": [ ... ]
            // }
            String trimmed = existingJson.trim();
            if (trimmed.endsWith("}")) {
                trimmed = trimmed.substring(0, trimmed.lastIndexOf('}'));
            }
            sb.append(trimmed);
            sb.append(",\n");
            sb.append(indent).append("\"time_metadata\": {\n");
        } else {
            // No existing file: create a new JSON with empty segments + time_metadata
            sb.append("{\n");
            sb.append(indent).append("\"segments\": [],\n");
            sb.append(indent).append("\"time_metadata\": {\n");
        }

        sb.append(indent).append("  \"timeGranularitySeconds\": ").append(timeGranularitySeconds).append(",\n");
        sb.append(indent).append("  \"minEpoch\": ").append(minEpoch).append(",\n");
        sb.append(indent).append("  \"maxEpoch\": ").append(maxEpoch).append(",\n");
        sb.append(indent).append("  \"bucketCount\": ").append(bucketCount).append("\n");
        sb.append(indent).append("}\n");
        sb.append("}\n");

        try (BufferedWriter writer = Files.newBufferedWriter(Paths.get(jsonFile), StandardCharsets.UTF_8)) {
            writer.write(sb.toString());
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to write time_metadata into JSON file " + jsonFile, e);
        }
    }
}