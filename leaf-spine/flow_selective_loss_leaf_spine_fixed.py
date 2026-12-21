"""Flow-selective-loss collection cell for the 2x4 leaf-spine topology.

This is the flow-selective counterpart of partial_loss_leaf_spine_fixed.py and
lossy_link_leaf_spine_fixed.py and is identical to them except for the fault: one
router drops DST_LOSS_PERCENT of the packets addressed to one receiver host (a tc
filter on the port it forwards them through), a gray failure that hits some flows and
spares the rest: the router's other traffic passes untouched, and at a leaf that
includes the other flows in the labelled region.  A fault is labelled on the faulty
router's regions that carry packets to that host: one region at a leaf, two or three
at a spine, so spine regions can be faulty.  dst_blackhole_leaf_spine_fixed.py is the
same fault at 100%.

It creates three logical paths through each forwarding router:

* r1 -> hN exercises p0-p2
* r2 -> hN exercises p1-p2
* r1 <-> r2 exercises p0-p1

It also creates 12 directional receiver-to-receiver paths: six requests
transit r1 and six independent reverse requests transit r2.  The reverse
requests do not depend on echo replies being returned.  The
complete plan therefore covers all 24 supplied regions with 24 logical
flows and 48 workers.

Traffic transmission is best effort.  The cell validates the static
24-region plan and requires route, P4, and netem configuration commands to
succeed, but it does not abort collection based on ping replies, interface
counters, process counts, or observed packet drops.  The one check that can
stop it is the destination filter's: a few seconds into each fault, its qdisc
counters must show packets to the faulty host caught and dropped and the
router's other traffic passed.

The cell expects the notebook to have already defined ``ips``, ``macs``,
``subnets``, ``hosts``, ``routers``, ``vslice``, ``email``,
``region_size``, ``router_to_region``, and
``region_to_index``.
"""

import json
import math
import random
import re
import shlex
import tarfile
import threading
import time
from concurrent import futures
from itertools import combinations

from scripts import issue_router_X_no_ping_test_leaf_spine
from scripts import issue_router_X_no_ping_test_leaf_spine_concurrent
from scripts.leaf_spine_small_spec import (
    SOURCE_INTERNAL_PORT,
    SOURCE_NAMESPACE_NAMES,
    SOURCE_ROUTER_NAMES,
)


SOURCE_HOSTS = SOURCE_ROUTER_NAMES
DESTINATION_ROUTERS = {
    "h1": "r3",
    "h2": "r4",
    "h3": "r5",
    "h4": "r6",
}
RECEIVER_HOSTS = tuple(DESTINATION_ROUTERS)
FORWARDING_ROUTER_ORDER = tuple(DESTINATION_ROUTERS.values())
FORWARDING_ROUTERS = frozenset(FORWARDING_ROUTER_ORDER)
SOURCE_ROUTER_PORT = {
    "r1": 0,
    "r2": 1,
}
EXPECTED_PORT_PAIRS = frozenset({
    (0, 1),
    (0, 2),
    (1, 2),
})
EXPECTED_REGIONS_BY_NODE = {
    "r1": frozenset(combinations((0, 1, 2, 3), 2)),
    "r2": frozenset(combinations((4, 5, 6, 7), 2)),
    "r3": frozenset({(0, 4), (0, 8), (4, 8)}),
    "r4": frozenset({(1, 5), (1, 9), (5, 9)}),
    "r5": frozenset({(2, 6), (2, 10), (6, 10)}),
    "r6": frozenset({(3, 7), (3, 11), (7, 11)}),
}
EXPECTED_REGION_COUNT = sum(
    len(regions)
    for regions in EXPECTED_REGIONS_BY_NODE.values()
)
# Share of the packets addressed to the faulty destination that the faulty router
# drops.  At a leaf, the labelled region also carries flows to other hosts, which pass
# untouched; at a spine, every flow in a labelled region goes to the faulty host.
DST_LOSS_PERCENT = 20

# Faulty (router, destination host) pairs, one per fault set.  The router drops only
# packets addressed to that host's subnet, on the port its rules forward them through.
# Each leaf faults a host in another rack, so only its own host's packets to that host
# are hit.  Each spine faults two hosts that host-to-host traffic reaches through it
# (r1 forwards traffic to higher-numbered hosts, r2 to lower-numbered ones); r1/h1 and
# r2/h4 are left out because only the unmonitored source-namespace port would carry
# their packets.
FAULT_TARGETS = (
    ("r3", "h2"),
    ("r4", "h3"),
    ("r5", "h4"),
    ("r6", "h1"),
    ("r1", "h3"),
    ("r1", "h4"),
    ("r2", "h1"),
    ("r2", "h2"),
)

# How long after a fault is applied the destination filter's counters are checked.
DST_FILTER_CHECK_SECONDS = 3

# Which run this is.  RUN sets the data split, the fault and recovery durations and
# the fault order together, so they always match.  One fault at a time (no concurrent
# faults).  With 8 fault sets, training faults are 90 s so the run stays within
# MAX_RUN_MINUTES.  Collect in this order; singles_test is also the pilot, so check
# its archive before going on:
#   singles_test -> singles_val -> singles_train
RUN = "singles_test"
RUN_SETTINGS = {
    #                 split    faults/set  fault s  recovery s  shuffle order
    "singles_test":  ("test",  1,           60,      20,         False),
    "singles_val":   ("val",   1,           60,      20,         False),
    "singles_train": ("train", 1,           90,      30,         True),
}
if RUN not in RUN_SETTINGS:
    raise ValueError(f"RUN must be one of {', '.join(RUN_SETTINGS)}, got {RUN!r}")
(DATA_SPLIT, FAULT_CONCURRENCY, FAULT_DURATION_SECONDS, RECOVERY_SECONDS,
 SHUFFLE_FAULT_ORDER) = RUN_SETTINGS[RUN]

# Training runs shuffle the fault order so clock drift during a run does not line up
# with the same routers in every run; use a different seed for each extra training run.
FAULT_ORDER_SEED = 1

# Exported archives: region_stats_<split>_leaf_spine<ARCHIVE_SUFFIX>.tar.gz.  The
# suffix names the fault and its size, so runs never overwrite other experiments.
ARCHIVE_SUFFIX = f"_flow_selective_loss_{DST_LOSS_PERCENT}pct"

# Longest run the SPADE heap handles comfortably (time-metadata step).
MAX_RUN_MINUTES = 18

# Keep every echo request in one unfragmented frame.  The first monitor appends
# a 16-byte trailer and each analyzer copy adds an 88-byte header, so payloads
# above 1368 bytes push frames past the 1500-byte MTU and the analyzer never
# sees them.  The interval prevents an unrestricted flood from starving
# lower-rate paths.
PING_PAYLOAD_BYTES = 1300
PING_WORKERS_PER_FLOW = 2
PING_INTERVAL_SECONDS = 0.1

# Small packets verify forwarding without depending on fragmentation.
PREFLIGHT_PAYLOAD_BYTES = 56
PREFLIGHT_PACKET_COUNT = 5
LOSS_PREFLIGHT_PACKET_COUNT = 20
PREFLIGHT_INTERVAL_SECONDS = 0.05
PREFLIGHT_TIMEOUT_SECONDS = 2

# Packet-counter verification proves that the intended physical links, rather
# than merely the expected ping processes, are carrying experiment traffic.
LINK_ACTIVITY_WINDOW_SECONDS = 3
MINIMUM_LINK_PACKET_DELTA = 5
# Use a larger, retryable sample for experiment-size counter checks.  A five-packet
# sample was too short on BMv2/veth paths: the command could finish before all
# interface statistics became visible.
REGION_VERIFY_PACKET_COUNT = 20
REGION_VERIFY_ATTEMPTS = 3
REGION_COUNTER_SETTLE_SECONDS = 0.25
MINIMUM_REGION_PACKET_DELTA = 5

NETEM_QUEUE_LIMIT_PACKETS = 10_000
MINIMUM_ANALYZER_REGION_COVERAGE = 0.80

TC_SUCCESS_MARKER = "__TC_COMMAND_SUCCESS__"
PING_SUCCESS_MARKER = "__PING_COMMAND_SUCCESS__"
CONFIG_SUCCESS_MARKER = "__CONFIG_COMMAND_SUCCESS__"

ping_threads = []


def capture_result(result):
    """Normalize FABlib execute and execute_thread results."""

    if isinstance(result, tuple):
        stdout = result[0] or ""
        stderr = result[1] or ""
    else:
        stdout = "" if result is None else str(result)
        stderr = ""

    return str(stdout), str(stderr)


def make_flow(
    flow_id,
    source_name,
    target_name,
    target_ip,
    source_ip,
    router_name,
    flow_type,
    port_pair,
):
    return {
        "id": flow_id,
        "source": source_name,
        "target": target_name,
        "target_ip": str(target_ip),
        "source_ip": str(source_ip),
        "router": router_name,
        "type": flow_type,
        "port_pair": tuple(sorted(port_pair)),
        "path": router_name,
        "path_routers": frozenset({router_name}),
    }


def build_traffic_flows():
    """Build the 12 flows covering all r3-r6 port-pair regions."""

    flows = []

    for router_index, (destination_name, router_name) in enumerate(
        DESTINATION_ROUTERS.items()
    ):
        # p0-p2 and p1-p2.
        for source_name in SOURCE_HOSTS:
            flows.append(
                make_flow(
                    flow_id=(
                        f"{source_name}_{destination_name}_via_{router_name}"
                    ),
                    source_name=source_name,
                    target_name=destination_name,
                    target_ip=ips[destination_name][0],
                    source_ip=ips[source_name][router_index],
                    router_name=router_name,
                    flow_type="source-to-receiver",
                    port_pair=(
                        SOURCE_ROUTER_PORT[source_name],
                        2,
                    ),
                )
            )

        # p0-p1.  Alternate the initiating host so r1 and r2 each own six
        # logical flows overall.
        if router_index % 2 == 0:
            peer_source, peer_target = "r1", "r2"
        else:
            peer_source, peer_target = "r2", "r1"

        flows.append(
            make_flow(
                flow_id=f"{peer_source}_{peer_target}_via_{router_name}",
                source_name=peer_source,
                target_name=peer_target,
                target_ip=ips[peer_target][router_index],
                source_ip=ips[peer_source][router_index],
                router_name=router_name,
                flow_type="source-to-source",
                port_pair=(0, 1),
            )
        )

    return flows


def build_source_host_region_flows():
    """
    Build 12 directional receiver-to-receiver flows.

    For each pair a<b, the request follows:
        hA -> routerA -> r1 -> routerB -> hB

    A separate reverse request follows:
        hB -> routerB -> r2 -> routerA -> hA

    The separate flows keep r2 coverage independent of echo replies.
    """

    flows = []

    for left_index, right_index in combinations(
        range(len(RECEIVER_HOSTS)),
        2,
    ):
        source_name = RECEIVER_HOSTS[left_index]
        target_name = RECEIVER_HOSTS[right_index]
        left_router = FORWARDING_ROUTER_ORDER[left_index]
        right_router = FORWARDING_ROUTER_ORDER[right_index]
        port_pair = (left_index, right_index)

        flows.append({
            "id": (
                f"{source_name}_{target_name}_via_"
                f"r1"
            ),
            "source": source_name,
            "target": target_name,
            "target_ip": str(ips[target_name][0]),
            "source_ip": str(ips[source_name][0]),
            "router": None,
            "type": "receiver-to-receiver-transit",
            "port_pair": port_pair,
            "source_host_regions": {
                "r1": port_pair,
            },
            "path": (
                f"{left_router}->r1->{right_router}"
            ),
            "path_routers": frozenset({
                left_router,
                right_router,
            }),
        })
        flows.append({
            "id": (
                f"{target_name}_{source_name}_via_"
                f"r2"
            ),
            "source": target_name,
            "target": source_name,
            "target_ip": str(ips[source_name][0]),
            "source_ip": str(ips[target_name][0]),
            "router": None,
            "type": "receiver-to-receiver-transit",
            "port_pair": port_pair,
            "source_host_regions": {
                "r2": tuple(
                    4 + port_number
                    for port_number in port_pair
                ),
            },
            "path": (
                f"{right_router}->r2->{left_router}"
            ),
            "path_routers": frozenset({
                left_router,
                right_router,
            }),
        })

    return flows


def validate_traffic_plan(flows):
    """Require p0-p1, p0-p2, and p1-p2 coverage on every router."""

    failures = []

    for router_name in FORWARDING_ROUTER_ORDER:
        router_flows = [
            flow for flow in flows if flow["router"] == router_name
        ]
        receiver_sources = {
            flow["source"]
            for flow in router_flows
            if flow["type"] == "source-to-receiver"
        }
        peer_flows = [
            flow
            for flow in router_flows
            if flow["type"] == "source-to-source"
        ]
        observed_port_pairs = {
            flow["port_pair"]
            for flow in router_flows
        }

        if receiver_sources != set(SOURCE_HOSTS):
            failures.append(
                f"{router_name}: receiver sources are "
                f"{sorted(receiver_sources)}, expected {sorted(SOURCE_HOSTS)}"
            )
        if len(peer_flows) != 1:
            failures.append(
                f"{router_name}: expected one source-to-source flow, "
                f"found {len(peer_flows)}"
            )
        if len(router_flows) != 3:
            failures.append(
                f"{router_name}: expected three region flows, "
                f"found {len(router_flows)}"
            )
        if observed_port_pairs != EXPECTED_PORT_PAIRS:
            failures.append(
                f"{router_name}: observed port pairs "
                f"{sorted(observed_port_pairs)}, expected "
                f"{sorted(EXPECTED_PORT_PAIRS)}"
            )

    expected_flow_count = sum(
        len(
            issue_router_X_no_ping_test_leaf_spine_concurrent
            .expected_region_pairs()[router_name]
        )
        for router_name in FORWARDING_ROUTER_ORDER
    )
    if len(flows) != expected_flow_count:
        failures.append(
            f"expected {expected_flow_count} total region flows, "
            f"found {len(flows)}"
        )

    if failures:
        raise RuntimeError(
            "Traffic-plan validation failed:\n" + "\n".join(failures)
        )

    print(
        "Traffic plan covers p0-p1, p0-p2, and p1-p2 "
        "on every forwarding router."
    )


def validate_complete_region_plan(
    forwarding_flows,
    source_host_flows,
):
    """Require traffic coverage for every supplied 24-region entry."""

    metadata_regions = {
        router_name: frozenset(
            tuple(sorted(region))
            for region in router_to_region.get(router_name, ())
        )
        for router_name in EXPECTED_REGIONS_BY_NODE
    }

    metadata_failures = []
    for router_name, expected_regions in (
        EXPECTED_REGIONS_BY_NODE.items()
    ):
        observed_regions = metadata_regions[router_name]
        if observed_regions != expected_regions:
            metadata_failures.append(
                f"{router_name}: metadata regions "
                f"{sorted(observed_regions)}, expected "
                f"{sorted(expected_regions)}"
            )

    if len(region_to_index) != EXPECTED_REGION_COUNT:
        metadata_failures.append(
            f"region_to_index has {len(region_to_index)} entries, "
            f"expected {EXPECTED_REGION_COUNT}"
        )
    if region_size != EXPECTED_REGION_COUNT:
        metadata_failures.append(
            f"region_size is {region_size}, "
            f"expected {EXPECTED_REGION_COUNT}"
        )
    expected_indices = set(range(EXPECTED_REGION_COUNT))
    observed_indices = set(region_to_index.values())
    if observed_indices != expected_indices:
        metadata_failures.append(
            f"region indices are {sorted(observed_indices)}, "
            f"expected {sorted(expected_indices)}"
        )

    source_region_coverage = {
        router_name: {
            flow["source_host_regions"][router_name]
            for flow in source_host_flows
            if router_name in flow["source_host_regions"]
        }
        for router_name in SOURCE_HOSTS
    }

    for router_name in SOURCE_HOSTS:
        if (
            source_region_coverage[router_name]
            != EXPECTED_REGIONS_BY_NODE[router_name]
        ):
            metadata_failures.append(
                f"{router_name}: transit flows cover "
                f"{sorted(source_region_coverage[router_name])}, "
                f"expected "
                f"{sorted(EXPECTED_REGIONS_BY_NODE[router_name])}"
            )

    if len(source_host_flows) != 12:
        metadata_failures.append(
            f"expected 12 directional receiver-transit flows, "
            f"found {len(source_host_flows)}"
        )

    if len(forwarding_flows) != 12:
        metadata_failures.append(
            f"expected 12 forwarding-router flows, "
            f"found {len(forwarding_flows)}"
        )

    if metadata_failures:
        raise RuntimeError(
            "Complete region-plan validation failed:\n"
            + "\n".join(metadata_failures)
        )

    print(
        "Traffic plan covers all 24 supplied regions: "
        "six on r1, six on r2, and three on each of r3-r6."
    )


def run_node_commands(nodes_by_name, commands_by_name):
    """Run checked configuration commands on a set of FABlib nodes."""

    jobs = {}

    for node_name, command in commands_by_name.items():
        wrapped_command = (
            "set -e; "
            f"{command}; "
            f"printf '\\n{CONFIG_SUCCESS_MARKER}\\n'"
        )
        jobs[node_name] = nodes_by_name[node_name].execute_thread(
            wrapped_command
        )

    futures.wait(list(jobs.values()))

    failures = []
    for node_name, job in jobs.items():
        try:
            stdout, stderr = capture_result(job.result())
        except Exception as error:
            failures.append(
                f"{node_name}: execution error: {error!r}"
            )
            continue

        if CONFIG_SUCCESS_MARKER not in stdout:
            failures.append(
                f"{node_name}: stdout={stdout!r}, "
                f"stderr={stderr!r}"
            )

    if failures:
        raise RuntimeError(
            "Transit-path configuration failed:\n"
            + "\n".join(failures)
        )


def receiver_interface_name(receiver_name):
    return hosts[receiver_name].get_component(
        name=f"{receiver_name}p0"
    ).get_interfaces()[0].get_device_name()


def configure_receiver_transit_routes():
    """Route every remote receiver subnet to the attached router."""

    commands = {}

    for receiver_index, receiver_name in enumerate(RECEIVER_HOSTS):
        interface = receiver_interface_name(receiver_name)
        router_name = FORWARDING_ROUTER_ORDER[receiver_index]
        gateway = ips[router_name][2]
        route_commands = []

        for target_index, target_name in enumerate(RECEIVER_HOSTS):
            if target_index == receiver_index:
                continue
            route_commands.append(
                f"sudo ip route replace "
                f"{shlex.quote(str(subnets[target_name][0]))} "
                f"via {shlex.quote(str(gateway))} "
                f"dev {shlex.quote(interface)}"
            )

        commands[receiver_name] = "; ".join(route_commands)

    run_node_commands(hosts, commands)


def configure_complete_region_paths():
    """Install receiver routes; P4 transit rules are in the base rule set."""

    configure_receiver_transit_routes()
    print(
        "Configured receiver transit routes through BMv2 r1/r2 "
        "for all 24 regions."
    )


def remove_receiver_transit_routes():
    """Remove only the remote-receiver routes added by this cell."""

    commands = {}

    for receiver_index, receiver_name in enumerate(RECEIVER_HOSTS):
        route_commands = []

        for target_index, target_name in enumerate(RECEIVER_HOSTS):
            if target_index == receiver_index:
                continue
            route_commands.append(
                f"sudo ip route del "
                f"{shlex.quote(str(subnets[target_name][0]))} "
                "2>/dev/null || true"
            )

        commands[receiver_name] = "; ".join(route_commands)

    run_node_commands(hosts, commands)


def reset_complete_region_paths():
    """Remove temporary host routes and restore the base P4 rule set."""

    cleanup_failures = []
    cleanup_actions = (
        (
            "receiver-route cleanup",
            remove_receiver_transit_routes,
        ),
        (
            "base P4 rule restoration",
            lambda: issue_router_X_no_ping_test_leaf_spine.start_exercise(
                vslice,
                email,
                macs,
                ips,
                subnets,
                hosts,
                routers,
                99,
            ),
        ),
    )

    for description, action in cleanup_actions:
        try:
            action()
        except Exception as error:
            cleanup_failures.append(
                f"{description}: {error!r}"
            )

    if cleanup_failures:
        raise RuntimeError(
            "One or more transit-path cleanup actions failed:\n"
            + "\n".join(cleanup_failures)
        )

    print("Removed temporary receiver routes and restored base P4 rules.")


def finite_ping_command(
    flow,
    packet_count,
    payload_bytes=PREFLIGHT_PAYLOAD_BYTES,
):
    """Return a route-verification command with an explicit source address."""

    if flow["source"] in SOURCE_HOSTS:
        command_prefix = (
            "sudo ip netns exec "
            f"{SOURCE_NAMESPACE_NAMES[flow['source']]}"
        )
    else:
        command_prefix = "sudo"

    return (
        f"{command_prefix} ping -n -q "
        f"-c {packet_count} "
        f"-i {PREFLIGHT_INTERVAL_SECONDS} "
        f"-W {PREFLIGHT_TIMEOUT_SECONDS} "
        f"-I {shlex.quote(flow['source_ip'])} "
        f"-s {payload_bytes} "
        f"{shlex.quote(flow['target_ip'])}"
    )


def preflight_traffic_flows(
    flows,
    description="Preflight",
    packet_count=PREFLIGHT_PACKET_COUNT,
):
    """Require every supplied route to deliver at least one reply."""

    print(f"{description}: checking {len(flows)} traffic paths...")
    jobs = []

    for flow in flows:
        command = (
            f"{finite_ping_command(flow, packet_count)} && "
            f"printf '\\n{PING_SUCCESS_MARKER}\\n'"
        )
        jobs.append(
            (flow, hosts[flow["source"]].execute_thread(command))
        )

    futures.wait([job for _, job in jobs])
    failures = []

    for flow, job in jobs:
        try:
            stdout, stderr = capture_result(job.result())
        except Exception as error:
            failures.append(f"{flow['id']}: execution error: {error!r}")
            continue

        if PING_SUCCESS_MARKER not in stdout:
            failures.append(
                f"{flow['id']} "
                f"({flow['source_ip']} -> {flow['target_ip']}): "
                f"stdout={stdout!r}, stderr={stderr!r}"
            )
        else:
            print(
                f"  OK: {flow['source']} -> {flow['target']} "
                f"through {flow['path']}"
            )

    if failures:
        raise RuntimeError(
            f"{description} failed. Do not collect this run:\n"
            + "\n".join(failures)
        )


def flood_ping_command(flow):
    """Return the bounded version of the established flood traffic."""

    # Bind the source address as well as relying on the destination-specific
    # route.  This keeps every long-running worker on its intended r3-r6 path.
    if flow["source"] in SOURCE_HOSTS:
        command_prefix = (
            "sudo ip netns exec "
            f"{SOURCE_NAMESPACE_NAMES[flow['source']]}"
        )
    else:
        command_prefix = "sudo"

    return (
        f"{command_prefix} ping -f "
        f"-i {PING_INTERVAL_SECONDS} "
        "-l 1 "
        f"-I {shlex.quote(flow['source_ip'])} "
        f"-s {PING_PAYLOAD_BYTES} "
        f"{shlex.quote(flow['target_ip'])} "
        ">/dev/null 2>&1"
    )


def ping_process_pattern(flow):
    """Match only the ping child, not sudo, pgrep, or pkill."""

    return (
        "(^|/)[p]ing -f "
        f"-i {PING_INTERVAL_SECONDS} "
        "-l 1 "
        f"-I {flow['source_ip']} "
        f"-s {PING_PAYLOAD_BYTES} "
        f"{flow['target_ip']}"
    )


def start_continuous_ping(flow, worker_number):
    """Start one remote experiment worker in a local daemon thread."""

    command = flood_ping_command(flow)

    def run():
        print(
            f"Starting worker {worker_number}: "
            f"{flow['source']} -> {flow['target']} "
            f"through {flow['path']}"
        )
        try:
            _, stderr = capture_result(
                hosts[flow["source"]].execute(command)
            )
            print(
                f"Flood worker exited: {flow['id']} "
                f"worker={worker_number}"
            )
            if stderr:
                print(
                    f"{flow['id']} worker={worker_number}: "
                    f"stderr={stderr!r}"
                )
        except Exception as error:
            print(
                f"Flood worker failed: {flow['id']} "
                f"worker={worker_number}: {error!r}"
            )

    thread = threading.Thread(
        target=run,
        daemon=True,
        name=f"{flow['id']}_{worker_number}",
    )
    thread.start()
    ping_threads.append(thread)
    return thread


def verify_continuous_pings(flows):
    """Require the expected worker count for every logical flow."""

    failures = []

    for flow in flows:
        pattern = ping_process_pattern(flow)
        stdout, stderr = capture_result(
            hosts[flow["source"]].execute(
                f"pgrep -fc -- {shlex.quote(pattern)} || true",
                quiet=True,
            )
        )

        try:
            process_count = int(stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            process_count = 0

        if process_count != PING_WORKERS_PER_FLOW:
            failures.append(
                f"{flow['id']}: expected exactly "
                f"{PING_WORKERS_PER_FLOW} processes, found {process_count}; "
                f"stderr={stderr!r}"
            )

    if failures:
        raise RuntimeError(
            "Continuous traffic verification failed:\n"
            + "\n".join(failures)
        )

    print(
        f"Verified {len(flows) * PING_WORKERS_PER_FLOW} "
        "bounded flood processes."
    )


def stop_continuous_pings(flows):
    """Stop only the ping commands created by this experiment."""

    for flow in flows:
        pattern = ping_process_pattern(flow)
        hosts[flow["source"]].execute(
            f"sudo pkill -f -- {shlex.quote(pattern)} || true",
            quiet=True,
        )

    for thread in ping_threads:
        thread.join(timeout=2)
    ping_threads.clear()


def source_interface_name(source_name, router_name):
    """Return the source-host interface connected to one router."""

    router_index = FORWARDING_ROUTER_ORDER.index(router_name)
    return hosts[source_name].get_component(
        name=f"{source_name}p{router_index}"
    ).get_interfaces()[0].get_device_name()


def router_interface_name(router_name, port_number):
    """Return one forwarding-router data-interface name."""

    return routers[router_name].get_component(
        name=f"{router_name}p{port_number}"
    ).get_interfaces()[0].get_device_name()


def read_interface_counter(source_name, router_name, counter_name):
    interface = source_interface_name(source_name, router_name)
    path = f"/sys/class/net/{interface}/statistics/{counter_name}"
    stdout, stderr = capture_result(
        hosts[source_name].execute(
            f"cat {shlex.quote(path)}",
            quiet=True,
        )
    )

    try:
        return int(stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as error:
        raise RuntimeError(
            f"Cannot read {counter_name} for "
            f"{source_name}-{router_name} ({interface}): "
            f"stdout={stdout!r}, stderr={stderr!r}"
        ) from error


def read_router_interface_counter(
    router_name,
    port_number,
    counter_name,
):
    """Read one Linux packet counter on a BMv2 data interface."""

    interface = router_interface_name(router_name, port_number)
    path = f"/sys/class/net/{interface}/statistics/{counter_name}"
    stdout, stderr = capture_result(
        routers[router_name].execute(
            f"cat {shlex.quote(path)}",
            quiet=True,
        )
    )

    try:
        return int(stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as error:
        raise RuntimeError(
            f"Cannot read {counter_name} for "
            f"{router_name}/p{port_number} ({interface}): "
            f"stdout={stdout!r}, stderr={stderr!r}"
        ) from error


def router_port_packet_total(router_name, port_number):
    """Return RX+TX so either direction contributes to verification."""

    return (
        read_router_interface_counter(
            router_name,
            port_number,
            "rx_packets",
        )
        + read_router_interface_counter(
            router_name,
            port_number,
            "tx_packets",
        )
    )


def verify_region_flow_activity(flows):
    """
    Prove that every logical flow increments both ports of its region.

    This check runs before the continuous workers, so unrelated experiment
    traffic cannot make an incorrectly routed flow appear healthy.
    """

    failures = []

    for flow in flows:
        router_name = flow["router"]
        port_pair = flow["port_pair"]
        baseline = {
            port_number: router_port_packet_total(
                router_name,
                port_number,
            )
            for port_number in port_pair
        }

        stdout = ""
        stderr = ""
        deltas = {
            port_number: 0
            for port_number in port_pair
        }

        for attempt in range(1, REGION_VERIFY_ATTEMPTS + 1):
            ping_command = finite_ping_command(
                flow,
                REGION_VERIFY_PACKET_COUNT,
                payload_bytes=PING_PAYLOAD_BYTES,
            )
            stdout, stderr = capture_result(
                hosts[flow["source"]].execute(
                    f"{ping_command} || true"
                )
            )

            # FABlib returns when the remote process exits, but veth/BMv2
            # interface statistics can become visible slightly later.
            time.sleep(REGION_COUNTER_SETTLE_SECONDS)
            after = {
                port_number: router_port_packet_total(
                    router_name,
                    port_number,
                )
                for port_number in port_pair
            }
            deltas = {
                port_number: (
                    after[port_number] - baseline[port_number]
                )
                for port_number in port_pair
            }

            print(
                f"  {flow['id']}: attempt {attempt}/"
                f"{REGION_VERIFY_ATTEMPTS}, ports {port_pair}, "
                f"cumulative packet deltas={deltas}"
            )

            if all(
                delta >= MINIMUM_REGION_PACKET_DELTA
                for delta in deltas.values()
            ):
                break

        if " 0 received" in stdout:
            print(
                f"    NOTE: no {PING_PAYLOAD_BYTES}-byte echo reply; "
                "interface traversal is used for this check."
            )
        if stderr:
            print(f"    ping stderr={stderr!r}")

        quiet_ports = {
            port_number: delta
            for port_number, delta in deltas.items()
            if delta < MINIMUM_REGION_PACKET_DELTA
        }
        if quiet_ports:
            failures.append(
                f"{flow['id']}: after {REGION_VERIFY_ATTEMPTS} "
                f"{REGION_VERIFY_PACKET_COUNT}-packet attempts, expected "
                f"activity on ports {port_pair}, insufficient cumulative "
                f"deltas={quiet_ports}; last stdout={stdout!r}, "
                f"last stderr={stderr!r}"
            )

    if failures:
        raise RuntimeError(
            "Region-flow activity verification failed:\n"
            + "\n".join(failures)
        )

    print(
        f"Verified all {len(flows)} r3-r6 port-pair regions "
        "with router-interface counters."
    )


def source_host_port_packet_total(source_name, port_number):
    """Return RX+TX for one r1/r2 interface."""

    router_name = FORWARDING_ROUTER_ORDER[port_number]
    return (
        read_interface_counter(
            source_name,
            router_name,
            "rx_packets",
        )
        + read_interface_counter(
            source_name,
            router_name,
            "tx_packets",
        )
    )


def verify_source_host_region_activity(flows):
    """
    Prove that each directional transit request crosses its selected host.

    r1 and r2 use independent request flows, so coverage does not depend on
    the experiment ping receiving an echo reply.
    """

    failures = []

    for flow in flows:
        port_pair = flow["port_pair"]
        transit_source_hosts = tuple(
            flow["source_host_regions"]
        )
        baseline = {
            (source_name, port_number):
                source_host_port_packet_total(
                    source_name,
                    port_number,
                )
            for source_name in transit_source_hosts
            for port_number in port_pair
        }

        stdout = ""
        stderr = ""
        deltas = {
            key: 0
            for key in baseline
        }

        for attempt in range(1, REGION_VERIFY_ATTEMPTS + 1):
            ping_command = finite_ping_command(
                flow,
                REGION_VERIFY_PACKET_COUNT,
                payload_bytes=PING_PAYLOAD_BYTES,
            )
            stdout, stderr = capture_result(
                hosts[flow["source"]].execute(
                    f"{ping_command} || true"
                )
            )

            time.sleep(REGION_COUNTER_SETTLE_SECONDS)
            deltas = {
                key: (
                    source_host_port_packet_total(*key)
                    - previous
                )
                for key, previous in baseline.items()
            }

            print(
                f"  {flow['id']}: attempt {attempt}/"
                f"{REGION_VERIFY_ATTEMPTS}, source-host ports "
                f"{port_pair}, cumulative packet deltas={deltas}"
            )

            if all(
                delta >= MINIMUM_REGION_PACKET_DELTA
                for delta in deltas.values()
            ):
                break

        if " 0 received" in stdout:
            print(
                f"    NOTE: no {PING_PAYLOAD_BYTES}-byte echo reply; "
                "interface traversal is used for this check."
            )
        if stderr:
            print(f"    ping stderr={stderr!r}")

        quiet_ports = {
            key: delta
            for key, delta in deltas.items()
            if delta < MINIMUM_REGION_PACKET_DELTA
        }
        if quiet_ports:
            failures.append(
                f"{flow['id']}: after {REGION_VERIFY_ATTEMPTS} "
                f"{REGION_VERIFY_PACKET_COUNT}-packet attempts, "
                "insufficient cumulative source-host interface "
                f"deltas={quiet_ports}; last stdout={stdout!r}, "
                f"last stderr={stderr!r}"
            )

    if failures:
        raise RuntimeError(
            "Source-host region verification failed:\n"
            + "\n".join(failures)
        )

    print(
        "Verified all six r1 regions and all six r2 regions "
        "with source-host interface counters."
    )


def verify_source_link_activity(router_names):
    """Require sustained TX on both source-facing links of each router."""

    router_names = tuple(sorted(router_names))
    before = {}

    for router_name in router_names:
        for source_name in SOURCE_HOSTS:
            before[(source_name, router_name)] = {
                "tx": read_interface_counter(
                    source_name, router_name, "tx_packets"
                ),
                "rx": read_interface_counter(
                    source_name, router_name, "rx_packets"
                ),
            }

    time.sleep(LINK_ACTIVITY_WINDOW_SECONDS)
    failures = []
    warnings = []

    for router_name in router_names:
        for source_name in SOURCE_HOSTS:
            previous = before[(source_name, router_name)]
            tx_delta = (
                read_interface_counter(source_name, router_name, "tx_packets")
                - previous["tx"]
            )
            rx_delta = (
                read_interface_counter(source_name, router_name, "rx_packets")
                - previous["rx"]
            )

            print(
                f"  {source_name}-{router_name}: "
                f"TX +{tx_delta}, RX +{rx_delta}"
            )

            # TX proves that the dedicated physical path is populated.
            if tx_delta < MINIMUM_LINK_PACKET_DELTA:
                failures.append(
                    f"{source_name}-{router_name}: "
                    f"TX increased by only {tx_delta}"
                )

            # Expected loss can reduce replies.  Delivery is checked separately
            # by the finite pings, so low RX is diagnostic rather than fatal.
            if rx_delta < MINIMUM_LINK_PACKET_DELTA:
                warnings.append(
                    f"{source_name}-{router_name}: "
                    f"RX increased by only {rx_delta}"
                )

    if failures:
        raise RuntimeError(
            "Source-link transmission verification failed:\n"
            + "\n".join(failures)
        )

    for warning in warnings:
        print(f"  WARNING: {warning}")

    print(
        "Verified sustained transmission on every required "
        "source-router link."
    )


def router_data_interfaces(router_name):
    """Return every BMv2 data interface on one forwarding router."""

    return [
        router_interface_name(router_name, port_number)
        for port_number in range(len(macs[router_name]))
    ]


def run_router_commands(commands_by_router):
    """Run router commands concurrently and require remote success."""

    jobs = {}

    for router_name, command in commands_by_router.items():
        wrapped_command = (
            "set -e; "
            f"{command}; "
            f"printf '\\n{TC_SUCCESS_MARKER}\\n'"
        )
        jobs[router_name] = routers[router_name].execute_thread(
            wrapped_command
        )

    futures.wait(list(jobs.values()))

    for router_name, job in jobs.items():
        try:
            stdout, stderr = capture_result(job.result())
        except Exception as error:
            raise RuntimeError(
                f"Remote tc command failed on {router_name}: {error!r}"
            ) from error

        if TC_SUCCESS_MARKER not in stdout:
            raise RuntimeError(
                f"Remote tc command failed on {router_name}. "
                f"stdout={stdout!r}, stderr={stderr!r}"
            )


# The router port at the other end of each router-to-router link: leaf p0 connects to
# r1 and leaf p1 to r2, at the spine port numbered by the leaf.
LINK_PEERS = {
    **{
        (leaf, leaf_port): (spine, leaf_index)
        for leaf_index, leaf in enumerate(FORWARDING_ROUTER_ORDER)
        for leaf_port, spine in enumerate(SOURCE_HOSTS)
    },
    **{
        (spine, leaf_index): (leaf, leaf_port)
        for leaf_index, leaf in enumerate(FORWARDING_ROUTER_ORDER)
        for leaf_port, spine in enumerate(SOURCE_HOSTS)
    },
}

# Where each traffic endpoint attaches: a receiver host to its leaf's p2, a source
# namespace to its spine's internal, unmonitored port.
ATTACHMENT = {
    **{host: (leaf, 2) for host, leaf in DESTINATION_ROUTERS.items()},
    **{source: (source, SOURCE_INTERNAL_PORT) for source in SOURCE_HOSTS},
}

# Ports cleared before, between and after faults: every data port of every router (a
# fault can sit on any of them), which also removes qdiscs an earlier experiment left.
CLEARED_PORTS = (
    [(spine, port) for spine in SOURCE_HOSTS
     for port in range(len(FORWARDING_ROUTER_ORDER))]
    + [(leaf, port) for leaf in FORWARDING_ROUTER_ORDER for port in range(3)]
)

# Destination filter on the faulty port: a two-band prio root sends all traffic to
# band 1 (a plain FIFO), and a u32 filter moves IPv4 packets for the faulty host's
# subnet to band 2, whose netem child drops DST_LOSS_PERCENT of them.  The filter
# checks the EtherType itself (at -2, just before the IP header) instead of relying on
# the kernel's protocol field for frames BMv2 sends.
PASS_QDISC_HANDLE = "10:"
LOSS_QDISC_HANDLE = "20:"


def target_name(fault_target):
    router_name, destination = fault_target
    return f"{destination} at {router_name}"


def egress_port(router_name, destination):
    """The port the router's installed rules forward the destination's packets through."""

    subnet = subnets[destination][0]
    ports = [
        entry["egress_port"]
        for entry in issue_router_X_no_ping_test_leaf_spine_concurrent
        ._connected_destinations(router_name, macs, subnets)
        if entry["subnet"] == subnet
    ]
    if len(ports) != 1:
        raise RuntimeError(
            f"{router_name}: expected one rule for {destination} ({subnet}), "
            f"found egress ports {ports}"
        )
    return ports[0]


def destination_hops(sender, destination):
    """(router, ingress port, egress port) at each router from sender to destination."""

    router_name, ingress = ATTACHMENT[sender]
    hops = []
    for _ in range(len(routers)):
        egress = egress_port(router_name, destination)
        hops.append((router_name, ingress, egress))
        if (router_name, egress) not in LINK_PEERS:
            if (router_name, egress) != ATTACHMENT[destination]:
                raise RuntimeError(
                    f"{sender} -> {destination}: packets leave {router_name} port "
                    f"{egress}, which is not {destination}'s port"
                )
            return hops
        router_name, ingress = LINK_PEERS[(router_name, egress)]
    raise RuntimeError(f"{sender} -> {destination}: no path through the rules")


def destination_senders(destination, flows):
    """Endpoints that send packets to the destination: requests to it and its replies."""

    return sorted(
        {flow["source"] for flow in flows if flow["target"] == destination}
        | {flow["target"] for flow in flows if flow["source"] == destination}
    )


def monitors_of(router_name):
    return {monitor for region in router_to_region[router_name] for monitor in region}


def port_monitor(router_name, port):
    """The monitor on one router port, or None for a source-namespace port."""

    if (router_name, port) in LINK_PEERS:
        # A link's monitor is the only monitor both routers' regions share.
        monitors = monitors_of(router_name) & monitors_of(
            LINK_PEERS[(router_name, port)][0]
        )
    elif router_name in FORWARDING_ROUTERS and port == 2:
        # A leaf's host-link monitor is the one no spine region uses.
        monitors = monitors_of(router_name).difference(
            *(monitors_of(spine) for spine in SOURCE_HOSTS)
        )
    else:
        return None
    if len(monitors) != 1:
        raise RuntimeError(
            f"{router_name} port {port}: expected one monitor, found {sorted(monitors)}"
        )
    return next(iter(monitors))


def fault_target_regions(fault_targets, flows):
    """The faulty routers' regions that carry packets to each faulty destination."""

    regions = []
    for router_name, destination in fault_targets:
        for sender in destination_senders(destination, flows):
            for hop_router, ingress, egress in destination_hops(sender, destination):
                if hop_router != router_name:
                    continue
                monitors = {
                    port_monitor(router_name, ingress),
                    port_monitor(router_name, egress),
                }
                if None in monitors:
                    continue
                regions += [
                    region for region in router_to_region[router_name]
                    if set(region) == monitors and region not in regions
                ]
    return regions


def validate_fault_targets(fault_sets, flows):
    """Require every fault to sit off the host's own leaf and label at least one region."""

    failures = []
    for fault_set in fault_sets:
        for fault_target in fault_set:
            router_name, destination = fault_target
            if router_name not in routers or destination not in RECEIVER_HOSTS:
                failures.append(f"{fault_target}: unknown router or receiver host")
                continue
            if DESTINATION_ROUTERS[destination] == router_name:
                failures.append(
                    f"{target_name(fault_target)}: the host's own leaf; fault a "
                    "host in another rack"
                )
                continue
            if not fault_target_regions([fault_target], flows):
                failures.append(
                    f"{target_name(fault_target)}: no monitored region carries "
                    f"packets to {destination}"
                )
    if failures:
        raise RuntimeError("Fault-target validation failed:\n" + "\n".join(failures))

    for fault_set in fault_sets:
        for fault_target in fault_set:
            router_name, destination = fault_target
            print(
                f"  {target_name(fault_target)}: filter on port "
                f"{egress_port(router_name, destination)}, labelled regions "
                f"{sorted(fault_target_regions([fault_target], flows))}"
            )


def dst_loss_command(fault_target):
    """Drop DST_LOSS_PERCENT of the packets to one host on the port that forwards them."""

    router_name, destination = fault_target
    device = shlex.quote(
        router_interface_name(router_name, egress_port(router_name, destination))
    )
    return " && ".join((
        f"sudo tc qdisc replace dev {device} root handle 1: "
        f"prio bands 2 priomap {' '.join(['0'] * 16)}",
        f"sudo tc qdisc replace dev {device} parent 1:1 "
        f"handle {PASS_QDISC_HANDLE} pfifo limit {NETEM_QUEUE_LIMIT_PACKETS}",
        f"sudo tc qdisc replace dev {device} parent 1:2 "
        f"handle {LOSS_QDISC_HANDLE} netem limit {NETEM_QUEUE_LIMIT_PACKETS} "
        f"loss {DST_LOSS_PERCENT}%",
        f"sudo tc filter add dev {device} parent 1: protocol all prio 1 u32 "
        "match u16 0x0800 0xffff at -2 "
        f"match ip dst {shlex.quote(str(subnets[destination][0]))} flowid 1:2",
    ))


def apply_dst_loss(fault_targets):
    commands = {}
    for fault_target in fault_targets:
        commands.setdefault(fault_target[0], []).append(dst_loss_command(fault_target))
    run_router_commands(
        {router_name: " && ".join(target_commands)
         for router_name, target_commands in commands.items()}
    )


def clear_dst_loss():
    """Remove experiment qdiscs from every port in CLEARED_PORTS."""

    commands = {}
    for router_name, port in CLEARED_PORTS:
        commands.setdefault(router_name, []).append(
            f"sudo tc qdisc del "
            f"dev {shlex.quote(router_interface_name(router_name, port))} "
            "root 2>/dev/null || true"
        )
    run_router_commands(
        {router_name: "; ".join(port_commands)
         for router_name, port_commands in commands.items()}
    )


def read_dst_filter_stats(router_name, interface):
    """Return {qdisc handle: (packets sent, packets dropped)} for one interface."""

    stdout, stderr = capture_result(
        routers[router_name].execute(
            f"sudo tc -s qdisc show dev {shlex.quote(interface)}",
            quiet=True,
        )
    )
    stats = {
        handle: (int(packets), int(drops))
        for handle, packets, drops in re.findall(
            r"qdisc \S+ (\d+:) .*\n\s*Sent \d+ bytes (\d+) pkt \(dropped (\d+),",
            stdout,
        )
    }
    missing = {PASS_QDISC_HANDLE, LOSS_QDISC_HANDLE} - set(stats)
    if missing:
        raise RuntimeError(
            f"{router_name}/{interface}: no statistics for qdiscs {sorted(missing)}: "
            f"stdout={stdout!r}, stderr={stderr!r}"
        )
    return stats


def verify_dst_filters(fault_targets):
    """Require the filter to catch the host's packets, drop them, and pass the rest."""

    time.sleep(DST_FILTER_CHECK_SECONDS)
    failures = []

    for fault_target in fault_targets:
        router_name, destination = fault_target
        interface = router_interface_name(
            router_name, egress_port(router_name, destination)
        )
        try:
            stats = read_dst_filter_stats(router_name, interface)
        except RuntimeError as error:
            failures.append(str(error))
            continue

        passed, _ = stats[PASS_QDISC_HANDLE]
        sent, dropped = stats[LOSS_QDISC_HANDLE]
        print(
            f"  {target_name(fault_target)} ({interface}): other packets passed="
            f"{passed}; packets to {destination} sent={sent}, dropped={dropped}"
        )

        if sent + dropped < MINIMUM_LINK_PACKET_DELTA:
            failures.append(
                f"{target_name(fault_target)}: the filter caught only "
                f"{sent + dropped} packets to {destination}"
            )
        if dropped < 1:
            failures.append(f"{target_name(fault_target)}: netem recorded no drops")
        if DST_LOSS_PERCENT == 100 and sent > 0:
            failures.append(
                f"{target_name(fault_target)}: {sent} packets to {destination} "
                "were sent through a 100% loss qdisc"
            )
        if passed < MINIMUM_LINK_PACKET_DELTA:
            failures.append(
                f"{target_name(fault_target)}: only {passed} other packets passed, "
                "so the filter may be catching all traffic"
            )

    if failures:
        raise RuntimeError(
            "Destination-filter verification failed:\n" + "\n".join(failures)
        )


def write_region_label(regions):
    """Write one region-level multi-hot label (the given regions faulty) on the analyzer."""

    fault_vector = [0] * region_size

    for region in regions:
        fault_vector[region_to_index[region]] = 1

    values = " ".join(str(value) for value in fault_vector)
    epoch = time.time()
    vslice.analyzer.execute(
        f"printf '%s\\n' {shlex.quote(values)} "
        f"> /tmp/{epoch}_output.csv"
    )
    return epoch


def write_fault_label(fault_routers):
    """Write one region-level multi-hot label on the analyzer."""

    fault_vector = [0] * region_size

    for router_name in fault_routers:
        for region in router_to_region[router_name]:
            fault_vector[region_to_index[region]] = 1

    values = " ".join(str(value) for value in fault_vector)
    epoch = time.time()
    vslice.analyzer.execute(
        f"printf '%s\\n' {shlex.quote(values)} "
        f"> /tmp/{epoch}_output.csv"
    )
    return epoch


def canonical_router_name(value):
    value = str(value).strip().lower()
    if value.startswith("r"):
        value = value[1:]
    if not value.isdigit():
        raise ValueError(f"Invalid router value: {value!r}")
    return f"r{int(value)}"


def router_sort_key(router_name):
    return int(router_name[1:])


def normalize_candidate_fault_set(fault_set):
    if isinstance(fault_set, (str, int)):
        values = (fault_set,)
    else:
        values = tuple(fault_set)

    return tuple(
        sorted(
            {canonical_router_name(router_name) for router_name in values},
            key=router_sort_key,
        )
    )


def select_leaf_spine_fault_sets(candidate_fault_sets):
    """Keep unique, nonempty fault sets containing only r3-r6."""

    selected = []
    seen = set()

    for fault_set in candidate_fault_sets:
        try:
            normalized = normalize_candidate_fault_set(fault_set)
        except (TypeError, ValueError):
            continue

        if (
            normalized
            and set(normalized) <= FORWARDING_ROUTERS
            and normalized not in seen
        ):
            seen.add(normalized)
            selected.append(normalized)

    if not selected:
        raise ValueError(
            "concurrent_fault_sets contains no r3-r6-only fault sets; "
            "regenerate it from the current leaf-spine regions.csv"
        )

    return selected


def validate_fault_region_coverage(fault_sets):
    """Require fault injections for every faultable forwarding router."""

    missing_router_metadata = (
        FORWARDING_ROUTERS - set(router_to_region)
    )
    if missing_router_metadata:
        raise RuntimeError(
            "router_to_region is missing forwarding routers: "
            f"{sorted(missing_router_metadata)}"
        )

    expected_regions = {
        region
        for router_name in FORWARDING_ROUTERS
        for region in router_to_region[router_name]
    }
    selected_routers = {
        router_name
        for fault_set in fault_sets
        for router_name in fault_set
    }
    covered_regions = {
        region
        for router_name in selected_routers
        for region in router_to_region[router_name]
    }
    missing_routers = FORWARDING_ROUTERS - selected_routers
    missing_regions = expected_regions - covered_regions

    if missing_routers or missing_regions:
        raise RuntimeError(
            "Fault plan does not cover every forwarding region: "
            f"missing_routers={sorted(missing_routers)}, "
            f"missing_regions={sorted(missing_regions)}"
        )

    print(
        f"Fault plan covers all {len(expected_regions)} faultable "
        "r3-r6 region labels. The traffic plan independently covers "
        "all 24 regions."
    )


def expected_archive_regions():
    """Return the exact metadata row expected at each region index."""

    normalized_region_indices = {
        tuple(sorted(region)): index
        for region, index in region_to_index.items()
    }
    if len(normalized_region_indices) != EXPECTED_REGION_COUNT:
        raise RuntimeError(
            "Cannot build archive expectations from duplicate or "
            "incomplete normalized region keys."
        )

    rows = [None] * EXPECTED_REGION_COUNT
    for router_name, regions in EXPECTED_REGIONS_BY_NODE.items():
        for monitor_a, monitor_b in regions:
            region = (monitor_a, monitor_b)
            try:
                index = normalized_region_indices[region]
            except KeyError as error:
                raise RuntimeError(
                    f"region_to_index is missing region {region}"
                ) from error

            rows[index] = {
                "monitor_a": monitor_a,
                "monitor_b": monitor_b,
                "router_id": router_name,
            }

    if any(row is None for row in rows):
        raise RuntimeError(
            "One or more region indices have no expected metadata row."
        )

    return rows


def validate_region_stats_archive(
    archive_path,
    minimum_coverage=MINIMUM_ANALYZER_REGION_COVERAGE,
):
    """
    Require analyzer-level matched support for every supplied region.

    Run this after the later notebook cells generate the feature archive.
    Interface counters prove link traversal during collection; this check
    separately proves that the analyzer matched packets into all 24 feature
    columns.
    """

    if not 0 < minimum_coverage <= 1:
        raise ValueError(
            "minimum_coverage must be greater than 0 and at most 1"
        )

    with tarfile.open(archive_path, mode="r:*") as archive:
        members = {}
        for member in archive.getmembers():
            member_name = (
                member.name[2:]
                if member.name.startswith("./")
                else member.name
            )
            if member_name in members:
                raise RuntimeError(
                    f"Archive contains duplicate member {member_name!r}"
                )
            members[member_name] = member

        try:
            metadata_member = members["metadata.json"]
        except KeyError as error:
            raise RuntimeError(
                "Archive is missing metadata.json"
            ) from error

        metadata_file = archive.extractfile(metadata_member)
        if metadata_file is None:
            raise RuntimeError("metadata.json is not a regular file")
        metadata = json.load(metadata_file)

        expected_regions = expected_archive_regions()
        observed_regions = metadata.get("regions")
        if observed_regions != expected_regions:
            raise RuntimeError(
                "Archive region metadata does not match the supplied "
                "24-region ordering."
            )

        try:
            bucket_count = int(
                metadata["time_metadata"]["bucketCount"]
            )
        except (KeyError, TypeError, ValueError) as error:
            raise RuntimeError(
                "Archive has no valid time_metadata.bucketCount"
            ) from error
        if bucket_count <= 0:
            raise RuntimeError(
                f"Archive bucketCount must be positive, got {bucket_count}"
            )

        populated_buckets = [0] * EXPECTED_REGION_COUNT
        malformed_buckets = []

        for bucket_index in range(bucket_count):
            member_name = (
                "matched_support/"
                f"{bucket_index}_matched_support.csv"
            )
            member = members.get(member_name)
            if member is None:
                malformed_buckets.append(
                    f"missing {member_name}"
                )
                continue

            member_file = archive.extractfile(member)
            if member_file is None:
                malformed_buckets.append(
                    f"{member_name} is not a regular file"
                )
                continue

            try:
                values = [
                    float(value)
                    for value in member_file.read().split()
                ]
            except ValueError as error:
                malformed_buckets.append(
                    f"{member_name} contains a nonnumeric value: {error}"
                )
                continue

            if len(values) != EXPECTED_REGION_COUNT:
                malformed_buckets.append(
                    f"{member_name} has {len(values)} values; "
                    f"expected {EXPECTED_REGION_COUNT}"
                )
                continue
            if any(
                not math.isfinite(value) or value < 0
                for value in values
            ):
                malformed_buckets.append(
                    f"{member_name} contains a negative or nonfinite value"
                )
                continue

            for region_index, value in enumerate(values):
                if value > 0:
                    populated_buckets[region_index] += 1

        if malformed_buckets:
            raise RuntimeError(
                "Malformed analyzer matched-support data:\n"
                + "\n".join(malformed_buckets)
            )

    minimum_populated_buckets = math.ceil(
        bucket_count * minimum_coverage
    )
    insufficient_regions = []
    for region_index, populated_count in enumerate(populated_buckets):
        if populated_count < minimum_populated_buckets:
            region = expected_regions[region_index]
            insufficient_regions.append(
                f"index {region_index} "
                f"{region['monitor_a']}-{region['monitor_b']},"
                f"{region['router_id']}: "
                f"{populated_count}/{bucket_count} populated buckets"
            )

    if insufficient_regions:
        raise RuntimeError(
            "Analyzer did not populate every region in at least "
            f"{minimum_coverage:.0%} of buckets:\n"
            + "\n".join(insufficient_regions)
        )

    print(
        "Validated analyzer matched support for all "
        f"{EXPECTED_REGION_COUNT} regions across {bucket_count} buckets "
        f"(minimum coverage {minimum_coverage:.0%})."
    )
    return {
        "bucket_count": bucket_count,
        "populated_buckets": tuple(populated_buckets),
        "minimum_populated_buckets": minimum_populated_buckets,
    }


leaf_spine_fault_sets = [(fault_target,) for fault_target in FAULT_TARGETS]
if SHUFFLE_FAULT_ORDER:
    random.Random(FAULT_ORDER_SEED).shuffle(leaf_spine_fault_sets)
    print(f"Fault order shuffled with seed {FAULT_ORDER_SEED}.")

# The run opens with FAULT_DURATION_SECONDS of healthy traffic, then each fault set is
# followed by RECOVERY_SECONDS of healthy traffic.
planned_seconds = FAULT_DURATION_SECONDS + len(leaf_spine_fault_sets) * (
    FAULT_DURATION_SECONDS + RECOVERY_SECONDS
)
print(f"Run {RUN!r}: split {DATA_SPLIT!r}, {len(leaf_spine_fault_sets)} fault sets "
      f"({FAULT_DURATION_SECONDS} s faults, {RECOVERY_SECONDS} s recovery, "
      f"{'shuffled' if SHUFFLE_FAULT_ORDER else 'fixed order'}), about "
      f"{planned_seconds / 60:.1f} min. Exports as "
      f"region_stats_{DATA_SPLIT}_leaf_spine{ARCHIVE_SUFFIX}.tar.gz")
if planned_seconds > MAX_RUN_MINUTES * 60:
    raise ValueError(
        f"The run would take about {planned_seconds / 60:.1f} min, more than "
        f"MAX_RUN_MINUTES ({MAX_RUN_MINUTES}); shorten FAULT_DURATION_SECONDS or "
        "RECOVERY_SECONDS."
    )

print("Fault targets:", [target_name(fault_set[0]) for fault_set in leaf_spine_fault_sets])

forwarding_traffic_flows = build_traffic_flows()
source_host_traffic_flows = build_source_host_region_flows()
traffic_flows = (
    forwarding_traffic_flows
    + source_host_traffic_flows
)

validate_traffic_plan(forwarding_traffic_flows)
validate_complete_region_plan(
    forwarding_traffic_flows,
    source_host_traffic_flows,
)
validate_fault_targets(leaf_spine_fault_sets, traffic_flows)

print("Traffic flows:")
for flow in traffic_flows:
    print(
        f"  {flow['source']} -> {flow['target']} "
        f"through {flow['path']} ({flow['type']})"
    )
print(
    "Runtime traffic mode: best effort; reply, counter, process, and "
    "drop verification will not be run (the destination filter is "
    "checked once per fault)."
)


# Keep healthy forwarding rules installed throughout the experiment.
issue_router_X_no_ping_test_leaf_spine.start_exercise(
    vslice,
    email,
    macs,
    ips,
    subnets,
    hosts,
    routers,
    99,
)

complete_region_paths_configured = False
try:
    # Mark the cleanup as necessary before configuration begins, because a
    # remote failure can occur after only part of the path is installed.
    complete_region_paths_configured = True
    configure_complete_region_paths()

    # Clean up qdiscs left by an interrupted earlier run.  Configuration
    # commands remain checked even though traffic transmission is best effort.
    clear_dst_loss()

    for flow in traffic_flows:
        for worker_number in range(1, PING_WORKERS_PER_FLOW + 1):
            start_continuous_ping(flow, worker_number)

    # Give the best-effort workers time to start.  Individual worker failures
    # are logged by start_continuous_ping but do not abort data collection.
    time.sleep(3)

    healthy_epoch = write_fault_label(())
    print(f"Initial healthy label epoch={healthy_epoch}")
    time.sleep(FAULT_DURATION_SECONDS)

    for fault_index, fault_targets in enumerate(leaf_spine_fault_sets):
        fault_names = ", ".join(target_name(fault_target) for fault_target in fault_targets)

        if fault_index > 0:
            clear_dst_loss()
            recovery_epoch = write_fault_label(())
            print(
                f"Healthy recovery before {fault_names}; "
                f"label epoch={recovery_epoch}"
            )
            time.sleep(RECOVERY_SECONDS)
        else:
            clear_dst_loss()

        fault_interval_start = time.monotonic()
        apply_dst_loss(fault_targets)
        fault_epoch = write_region_label(
            fault_target_regions(fault_targets, traffic_flows)
        )

        print(
            f"Applied {DST_LOSS_PERCENT}% loss to packets for {fault_names}; "
            f"label epoch={fault_epoch}"
        )
        verify_dst_filters(fault_targets)

        # Keep the configured fault active for the full labeled interval.
        elapsed = time.monotonic() - fault_interval_start
        time.sleep(max(0.0, FAULT_DURATION_SECONDS - elapsed))

finally:
    try:
        clear_dst_loss()
        write_fault_label(())
    finally:
        try:
            stop_continuous_pings(traffic_flows)
        finally:
            if complete_region_paths_configured:
                reset_complete_region_paths()

# vslice.get_graph()
