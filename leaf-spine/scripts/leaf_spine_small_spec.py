"""Shared constants for the monitored 2x4 leaf-spine topology.

r1 and r2 are BMv2 routers with four monitored external ports.  Each also
has an unmonitored internal port connected to a Linux network namespace that
generates source traffic.  r3--r6 are three-port BMv2 edge routers.
"""

from ipaddress import IPv4Address


SOURCE_ROUTER_NAMES = ("r1", "r2")
EDGE_ROUTER_NAMES = ("r3", "r4", "r5", "r6")
ROUTER_NAMES = SOURCE_ROUTER_NAMES + EDGE_ROUTER_NAMES
RECEIVER_HOST_NAMES = ("h1", "h2", "h3", "h4")

FAULTABLE_ROUTER_NAMES = EDGE_ROUTER_NAMES

# Only these physical ports participate in monitored FABRIC networks.
MONITORED_ROUTER_PORTS = {
    **{
        router_name: ("p0", "p1", "p2", "p3")
        for router_name in SOURCE_ROUTER_NAMES
    },
    **{
        router_name: ("p0", "p1", "p2")
        for router_name in EDGE_ROUTER_NAMES
    },
}

# r1/r2 additionally bind BMv2 port 4 to an internal, unmonitored veth.
SOURCE_INTERNAL_PORT = 4
P4_PORT_COUNTS = {
    **{
        router_name: 5
        for router_name in SOURCE_ROUTER_NAMES
    },
    **{
        router_name: 3
        for router_name in EDGE_ROUTER_NAMES
    },
}

SOURCE_NAMESPACE_NAMES = {
    "r1": "src-r1",
    "r2": "src-r2",
}
SOURCE_SWITCH_INTERFACES = {
    "r1": "r1-src-sw",
    "r2": "r2-src-sw",
}
SOURCE_NAMESPACE_INTERFACES = {
    "r1": "src0",
    "r2": "src0",
}

# Locally administered, deterministic MACs for the internal veth endpoints.
SOURCE_SWITCH_PORT_MACS = {
    "r1": "02:00:00:01:04:01",
    "r2": "02:00:00:02:04:01",
}
SOURCE_NAMESPACE_MACS = {
    "r1": "02:00:00:01:04:02",
    "r2": "02:00:00:02:04:02",
}

SOURCE_GATEWAY_IPS = {
    "r1": IPv4Address("169.254.1.1"),
    "r2": IPv4Address("169.254.2.1"),
}
SOURCE_NAMESPACE_LINK_IPS = {
    "r1": IPv4Address("169.254.1.2"),
    "r2": IPv4Address("169.254.2.2"),
}
SOURCE_NAMESPACE_LINK_PREFIX = 30


def source_namespace_prefix(source_router_name):
    """Return the sudo/ip-netns prefix for one logical source."""

    return (
        "sudo ip netns exec "
        f"{SOURCE_NAMESPACE_NAMES[source_router_name]}"
    )
