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
import java.util.Set;
import java.util.TreeMap;
import java.util.HashMap;
import java.util.TreeSet;
import java.util.HashSet;
import java.util.List;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;

import java.io.FileWriter;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Paths;

import java.io.Serializable;
import java.io.ObjectOutputStream;
import java.io.FileOutputStream;

import spade.core.AbstractEdge;
import spade.core.AbstractVertex;
import spade.core.AbstractTransformer;
import spade.core.Graph;

public class ComputeRegionsMetadata extends AbstractTransformer {
    public static class Region implements Serializable, Comparable<Region> {
        private static final long serialVersionUID = 1L;

        private final Integer a;
        private final Integer b;

        public Integer getA() {
            return a;
        }

        public Integer getB() {
            return b;
        }

        public Region(String m1, String m2) {
            Integer i1 = Integer.parseInt(m1);
            Integer i2 = Integer.parseInt(m2);

            if (i1.compareTo(i2) <= 0) {
                this.a = i1;
                this.b = i2;
            } else {
                this.a = i2;
                this.b = i1;
            }
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Region)) return false;
            Region other = (Region) o;
            return a.equals(other.a) && b.equals(other.b);
        }

        // Region("m_i", "m_j") will have the same hashCode as Region("m_j, "m_i")
        @Override
        public int hashCode() {
            return Objects.hash(a, b);
        }

        @Override
        public String toString() {
            return a + "-" + b;
        }

         @Override
        public int compareTo(Region other) {
            int cmp = this.a.compareTo(other.a);
            if (cmp != 0) {
                return cmp;
            }
            return this.b.compareTo(other.b);
        }
    }

    private static final Logger logger = Logger.getLogger(ComputeRegionsMetadata.class.getName());

    @Override
    public Graph transform(Graph graph) {
        Map<String, Set<String>> agentToMonitors = new HashMap<>();
        Map<String, Set<String>> monitorToAgents = new HashMap<>();

        // Collect all WasControlledBy edges
        for (AbstractEdge edge : graph.edgeSet()) {
            if (!"WasControlledBy".equals(getAnnotationSafe(edge, "type"))) {
                continue;
            }

            AbstractVertex agent = edge.getParentVertex();
            AbstractVertex process = edge.getChildVertex();

            String agentId = agent.getAnnotation("id");
            String monitorId = process.getAnnotation("monitor_id");

            if (agentId == null || monitorId == null) continue;

            agentToMonitors.computeIfAbsent(agentId, k -> new HashSet<>()).add(monitorId);
            monitorToAgents.computeIfAbsent(monitorId, k -> new HashSet<>()).add(agentId);
        }

        logger.info("Agents found: " + agentToMonitors.size());
        logger.info("Monitors found: " + monitorToAgents.size());

        // Compute regions based on shared monitor_ids
        TreeMap<Region, String> regions = new TreeMap<>();

        for (Map.Entry<String, Set<String>> entry : monitorToAgents.entrySet()) {
            String sharedMonitor = entry.getKey();
            Set<String> agents = entry.getValue();

            // A shared monitor must appear in more than one agent
            if (agents.size() > 1) {
                for (String agent : agents) {
                    Set<String> monitors = agentToMonitors.get(agent);
                    if (monitors != null) {
                        for (String m : monitors) {
                            if (!m.equals(sharedMonitor)) {
                                regions.putIfAbsent(new Region(sharedMonitor, m), "");
                            }
                        }
                    }
                }
            }
        }

        for (Map.Entry<String, Set<String>> entry : agentToMonitors.entrySet()) {
            String agentId = entry.getKey();
            Set<String> monitors = entry.getValue();

            // Skip endpoints like h1, h2 that only see a single monitor
            if (monitors.size() < 2) {
                continue;
            }

            List<String> monitorList = new ArrayList<>(monitors);
            int n = monitorList.size();

            for (int i = 0; i < n; i++) {
                for (int j = i + 1; j < n; j++) {
                    Region region = new Region(monitorList.get(i), monitorList.get(j));

                    if (regions.containsKey(region)) {
                        regions.put(region, agentId);
                    }
                }
            }
        }

        logger.info("Regions computed: " + regions.size());

        // Write to txt file
        String csvFile = "/tmp/regions.csv";
        String serFile = "/tmp/regions.ser";
        String jsonFile = "/tmp/metadata.json";

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(csvFile))) {
            for (Map.Entry<Region, String> entry : regions.entrySet()) {
            Region region = entry.getKey();
            String routerId = entry.getValue();
            writer.write(region.toString() + "," + routerId);
            writer.newLine();
        }
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to write regions file", e);
        }

        // Serialize regions map to .ser file
        try (ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(serFile))) {
            oos.writeObject(regions);
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to write regions serialization file", e);
        }

        TreeSet<Integer> monitorIds = new TreeSet<>();
        for (String m : monitorToAgents.keySet()) {
            if (m == null) continue;
            try {
                monitorIds.add(Integer.parseInt(m.trim()));
            } catch (NumberFormatException ignored) {
                // if monitor_id isn't numeric, you can either skip or store as string instead
            }
        }

        // writeRegionsAsJson(regions, jsonFile);
        writeRegionsAsJson(regions, monitorIds, jsonFile);

        logger.info("Region computation complete. Output written to " + csvFile + " and " + serFile);

        return graph;
    }

    private void writeRegionsAsJson(TreeMap<Region, String> regions,
                                Set<Integer> monitorIds,
                                String jsonFile) {
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(jsonFile)))) {
            out.println("{");

            // monitor_ids: [0, 1, 2, ...]
            out.println("  \"monitor_ids\": [");
            boolean firstMon = true;
            for (Integer mid : monitorIds) {
                if (!firstMon) out.println(",");
                out.print("    " + mid);
                firstMon = false;
            }
            out.println();
            out.println("  ],");

            // regions: [...]
            out.println("  \"regions\": [");

            boolean first = true;
            for (Map.Entry<Region, String> entry : regions.entrySet()) {
                Region region = entry.getKey();
                String routerId = entry.getValue();

                if (!first) {
                    out.println(",");
                }
                out.print("    {");
                out.print("\"monitor_a\": " + region.getA());
                out.print(", \"monitor_b\": " + region.getB());

                if (routerId != null && !routerId.isEmpty()) {
                    out.print(", \"router_id\": \"" + routerId + "\"");
                } else {
                    out.print(", \"router_id\": null");
                }
                out.print("}");

                first = false;
            }

            out.println();
            out.println("  ]");
            out.println("}");
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to write regions JSON file", e);
        }
    }
}
