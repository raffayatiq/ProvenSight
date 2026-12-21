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
import java.util.logging.Level;
import java.util.logging.Logger;

import spade.core.AbstractEdge;
import spade.core.AbstractTransformer;
import spade.core.Graph;

public class EliminateIPv6ND extends AbstractTransformer {
	private static final Logger logger = Logger.getLogger(EliminateIPv6ND.class.getName());

	@Override
	public LinkedHashSet<ArgumentName> getArgumentNames() {
		return new LinkedHashSet<ArgumentName>();
	}

	@Override
	public Graph transform(Graph graph, ExecutionContext context) {
		Graph resultGraph = new Graph();

		for(AbstractEdge edge : graph.edgeSet()) {
			String icmpType = getAnnotationSafe(edge, "icmp_type");
			if (icmpType != null && !icmpType.isEmpty()) {
				continue;
			}

			resultGraph.putVertex(edge.getChildVertex());
			resultGraph.putVertex(edge.getParentVertex());
			resultGraph.putEdge(edge);
		}

		return resultGraph;
	}
}