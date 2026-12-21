"""Install forwarding rules and concurrent faults for the 2x4 topology.

This module matches ``custom_setup_leaf_spine_small.py``:

* ``r1`` and ``r2`` are five-port BMv2 routers.  Port 4 connects to an
  internal source namespace; ports 0--3 connect to r3--r6.
* ``r3``--``r6`` are three-port BMv2 edge routers.
* ``h1``--``h4`` are receiver hosts attached to ``r3``--``r6``.

Every edge router has the same port layout:

* p0 -> r1
* p1 -> r2
* p2 -> its receiver host

The monitored ports produce six regions on each of r1/r2 and three regions
on each of r3--r6: 24 regions total.  Only r3--r6 are faultable.

A selected complete-fault router sends all matching traffic to invalid BMv2
port 10, preserving the behavior of the original fault exercise.
"""

from concurrent import futures
from itertools import combinations
from pathlib import Path
import re
import time

from .leaf_spine_small_spec import (
    EDGE_ROUTER_NAMES,
    FAULTABLE_ROUTER_NAMES,
    MONITORED_ROUTER_PORTS,
    P4_PORT_COUNTS,
    RECEIVER_HOST_NAMES,
    ROUTER_NAMES,
    SOURCE_INTERNAL_PORT,
    SOURCE_NAMESPACE_MACS,
    SOURCE_ROUTER_NAMES,
    SOURCE_SWITCH_PORT_MACS,
)


SOURCE_HOST_NAMES = SOURCE_ROUTER_NAMES
HOST_NAMES = SOURCE_HOST_NAMES + RECEIVER_HOST_NAMES
PORT_COUNTS = P4_PORT_COUNTS
MONITORED_PORT_COUNTS = {
    router_name: len(port_names)
    for router_name, port_names in MONITORED_ROUTER_PORTS.items()
}
COUNTER_VALUES = (0, 1, 2)
FAULT_EGRESS_PORT = 10
RULE_DIRECTORY = Path(__file__).resolve().parent
RULE_INSTALL_MARKER = "__LEAF_SPINE_RULES_INSTALLED__"

start_time = None
end_time = None
cached_answer = None


def _numeric_name_key(name):
    value = str(name)
    if len(value) < 2 or not value[1:].isdigit():
        raise ValueError(f"Expected hN or rN name, got {name!r}")
    return int(value[1:])


def _validate_topology_inputs(macs, hosts, routers):
    if set(hosts) != set(HOST_NAMES):
        raise ValueError(
            f"Expected source/receiver hosts {HOST_NAMES}, got "
            f"{tuple(sorted(hosts, key=_numeric_name_key))}"
        )
    if set(routers) != set(ROUTER_NAMES):
        raise ValueError(
            f"Expected BMv2 routers {ROUTER_NAMES}, got "
            f"{tuple(sorted(routers, key=_numeric_name_key))}"
        )

    missing_macs = set((*HOST_NAMES, *ROUTER_NAMES)) - set(macs)
    if missing_macs:
        raise ValueError(f"Missing MAC lists for: {sorted(missing_macs)}")

    for source_name in SOURCE_HOST_NAMES:
        if len(macs[source_name]) != len(EDGE_ROUTER_NAMES):
            raise ValueError(
                f"{source_name} must have one external MAC per edge router "
                f"({len(EDGE_ROUTER_NAMES)} total)"
            )

    for receiver_name in RECEIVER_HOST_NAMES:
        if len(macs[receiver_name]) != 1:
            raise ValueError(f"{receiver_name} must have one MAC")

    for router_name in ROUTER_NAMES:
        expected = MONITORED_PORT_COUNTS[router_name]
        if len(macs[router_name]) != expected:
            raise ValueError(
                f"{router_name} must have {expected} monitored MACs in "
                f"BMv2 port order; found {len(macs[router_name])}"
            )


def normalize_faulty_routers(faulty_routers):
    """Accept an int, rN string, iterable, or 0/99 healthy sentinel."""

    if faulty_routers is None:
        values = ()
    elif isinstance(faulty_routers, (int, str)):
        values = (faulty_routers,)
    else:
        values = tuple(faulty_routers)

    normalized = set()
    for value in values:
        if isinstance(value, str):
            value = value.strip().lower()
            if value in ("", "none", "healthy", "baseline"):
                continue
            if value.startswith("r"):
                value = value[1:]

        number = int(value)
        if number in (0, 99):
            continue

        router_name = f"r{number}"
        if router_name not in FAULTABLE_ROUTER_NAMES:
            raise ValueError(
                f"Unknown faultable router {router_name}; "
                f"expected one of {FAULTABLE_ROUTER_NAMES}"
            )
        normalized.add(router_name)

    return frozenset(normalized)


def expected_region_pairs():
    """Return all monitored unordered port-pair regions on each router."""

    return {
        router_name: tuple(combinations(range(port_count), 2))
        for router_name, port_count in MONITORED_PORT_COUNTS.items()
    }


def expected_region_count(macs=None, hosts=None, routers=None):
    """Return 24 after optionally validating live topology dictionaries."""

    if any(value is not None for value in (macs, hosts, routers)):
        if any(value is None for value in (macs, hosts, routers)):
            raise ValueError("macs, hosts, and routers must be supplied together")
        _validate_topology_inputs(macs, hosts, routers)

    return sum(
        len(port_pairs)
        for port_pairs in expected_region_pairs().values()
    )


def _destination(
    subnet,
    egress_port,
    destination_mac,
    source_mac,
):
    return {
        "subnet": subnet,
        "egress_port": egress_port,
        "destination_mac": destination_mac,
        "source_mac": source_mac,
    }


def _source_router_destinations(router_name, macs, subnets):
    """Return all destinations reachable through r1/r2."""

    source_index = SOURCE_ROUTER_NAMES.index(router_name)
    peer_source = SOURCE_ROUTER_NAMES[1 - source_index]
    destinations = []

    # Receiver subnets and peer-source aliases select one of the four
    # monitored external paths.
    for edge_index, edge_router in enumerate(EDGE_ROUTER_NAMES):
        external_destination_mac = macs[edge_router][source_index]
        external_source_mac = macs[router_name][edge_index]
        destinations.append(
            _destination(
                subnets[RECEIVER_HOST_NAMES[edge_index]][0],
                edge_index,
                external_destination_mac,
                external_source_mac,
            )
        )
        destinations.append(
            _destination(
                subnets[peer_source][edge_index],
                edge_index,
                external_destination_mac,
                external_source_mac,
            )
        )

    # All four local source aliases terminate at the internal namespace.
    for source_subnet in subnets[router_name]:
        destinations.append(
            _destination(
                source_subnet,
                SOURCE_INTERNAL_PORT,
                SOURCE_NAMESPACE_MACS[router_name],
                SOURCE_SWITCH_PORT_MACS[router_name],
            )
        )

    return tuple(destinations)


def _edge_router_destinations(router_name, macs, subnets):
    """Return local and transit destinations for one r3--r6 router."""

    edge_index = EDGE_ROUTER_NAMES.index(router_name)
    destinations = [
        _destination(
            subnets[SOURCE_ROUTER_NAMES[0]][edge_index],
            0,
            macs[SOURCE_ROUTER_NAMES[0]][edge_index],
            macs[router_name][0],
        ),
        _destination(
            subnets[SOURCE_ROUTER_NAMES[1]][edge_index],
            1,
            macs[SOURCE_ROUTER_NAMES[1]][edge_index],
            macs[router_name][1],
        ),
    ]

    for receiver_index, receiver_name in enumerate(RECEIVER_HOST_NAMES):
        if receiver_index == edge_index:
            egress_port = 2
            destination_mac = macs[receiver_name][0]
        elif receiver_index > edge_index:
            # Increasing receiver index transits r1.
            egress_port = 0
            destination_mac = macs["r1"][edge_index]
        else:
            # Decreasing receiver index transits r2.
            egress_port = 1
            destination_mac = macs["r2"][edge_index]

        destinations.append(
            _destination(
                subnets[receiver_name][0],
                egress_port,
                destination_mac,
                macs[router_name][egress_port],
            )
        )

    return tuple(destinations)


def _connected_destinations(router_name, macs, subnets):
    if router_name in SOURCE_ROUTER_NAMES:
        return _source_router_destinations(
            router_name,
            macs,
            subnets,
        )
    return _edge_router_destinations(
        router_name,
        macs,
        subnets,
    )


def _validate_subnets(subnets):
    missing = set(HOST_NAMES) - set(subnets)
    if missing:
        raise ValueError(f"Missing host subnets for: {sorted(missing)}")

    for source_name in SOURCE_HOST_NAMES:
        if len(subnets[source_name]) != len(EDGE_ROUTER_NAMES):
            raise ValueError(
                f"{source_name} must have one alias subnet per edge router"
            )

    for receiver_name in RECEIVER_HOST_NAMES:
        if len(subnets[receiver_name]) != 1:
            raise ValueError(f"{receiver_name} must have one subnet")


def _validate_healthy_routes(macs, subnets):
    """Verify that each rule crosses a real link and covers all regions."""

    _validate_subnets(subnets)
    observed = {router_name: set() for router_name in ROUTER_NAMES}

    for router_name in ROUTER_NAMES:
        destinations = _connected_destinations(
            router_name,
            macs,
            subnets,
        )
        egress_ports = {
            entry["egress_port"]
            for entry in destinations
        }
        if egress_ports != set(range(PORT_COUNTS[router_name])):
            raise RuntimeError(
                f"{router_name} destinations do not cover all ports"
            )

        for destination in destinations:
            egress_port = destination["egress_port"]
            for ingress_port in range(PORT_COUNTS[router_name]):
                if ingress_port != egress_port:
                    observed[router_name].add(
                        tuple(sorted((ingress_port, egress_port)))
                    )

    expected = {
        router_name: set(port_pairs)
        for router_name, port_pairs in expected_region_pairs().items()
    }
    uncovered = {
        router_name: expected[router_name] - observed[router_name]
        for router_name in ROUTER_NAMES
        if expected[router_name] - observed[router_name]
    }
    if uncovered:
        raise RuntimeError(
            f"Healthy forwarding misses monitored regions: {uncovered}"
        )

    return True


def _forwarding_line(
    subnet,
    ingress_port,
    counter,
    destination_mac,
    source_mac,
    egress_port,
):
    return (
        f"table_add table_internet forward {subnet} {ingress_port} "
        f"{counter} => {destination_mac} {source_mac} {egress_port}\n"
    )


def build_rule_texts(
    macs,
    subnets,
    hosts,
    routers,
    faulty_routers=None,
):
    """Build rules for all six BMv2 routers without installing them."""

    _validate_topology_inputs(macs, hosts, routers)
    _validate_healthy_routes(macs, subnets)
    faulty = normalize_faulty_routers(faulty_routers)
    texts = {}

    for router_name in ROUTER_NAMES:
        lines = [
            "load_new_config_file router-1.json\n",
            "swap_configs\n",
        ]

        installed_keys = set()
        for destination in _connected_destinations(
            router_name,
            macs,
            subnets,
        ):
            destination_subnet = destination["subnet"]
            healthy_port = destination["egress_port"]
            for ingress_port in range(PORT_COUNTS[router_name]):
                # Hosts on a directly connected subnet do not send traffic
                # back out the same router port.
                if ingress_port == healthy_port:
                    continue

                for counter in COUNTER_VALUES:
                    key = (
                        str(destination_subnet),
                        ingress_port,
                        counter,
                    )
                    if key in installed_keys:
                        raise RuntimeError(
                            f"{router_name}: duplicate P4 rule key {key}"
                        )
                    installed_keys.add(key)

                    installed_port = (
                        FAULT_EGRESS_PORT
                        if router_name in faulty
                        else healthy_port
                    )
                    lines.append(
                        _forwarding_line(
                            subnet=destination_subnet,
                            ingress_port=ingress_port,
                            counter=counter,
                            destination_mac=(
                                destination["destination_mac"]
                            ),
                            source_mac=destination["source_mac"],
                            egress_port=installed_port,
                        )
                    )

        texts[router_name] = "".join(lines)

    return faulty, texts


def _write_rule_files(rule_texts):
    files = {}

    for router_name, rule_text in rule_texts.items():
        path = RULE_DIRECTORY / f"rules_leaf_spine_{router_name}.txt"
        path.write_text(rule_text, encoding="utf-8")
        files[router_name] = str(path)

    return files


def _install_rule_files(routers, files):
    jobs = [
        routers[router_name].upload_file_thread(
            files[router_name],
            "/home/ubuntu/rules.txt",
        )
        for router_name in ROUTER_NAMES
    ]
    futures.wait(jobs)
    for job in jobs:
        job.result()

    jobs = [
        routers[router_name].execute_thread(
            "set -o pipefail; "
            "cat rules.txt | simple_switch_CLI && "
            f"printf '\\n{RULE_INSTALL_MARKER}\\n'"
        )
        for router_name in ROUTER_NAMES
    ]
    futures.wait(jobs)
    failures = []
    for router_name, job in zip(ROUTER_NAMES, jobs):
        result = job.result()
        if isinstance(result, tuple):
            stdout = str(result[0] or "")
            stderr = str(result[1] or "")
        else:
            stdout = "" if result is None else str(result)
            stderr = ""

        # simple_switch_CLI prints "RuntimeCmd: " as a prompt before every
        # command's output, so errors appear as "RuntimeCmd: Error: ..." or
        # "RuntimeCmd: Invalid ...".  It exits 0 even when commands fail, so
        # also require one added entry per table_add line.
        expected_entries = sum(
            line.startswith("table_add ")
            for line in Path(files[router_name])
            .read_text(encoding="utf-8")
            .splitlines()
        )
        added_entries = stdout.count("Entry has been added with handle")
        cli_errors = re.findall(
            r"(?im)^(?:RuntimeCmd:\s*)*((?:error|invalid)\b.*)$",
            stdout + "\n" + stderr,
        )

        problems = []
        if RULE_INSTALL_MARKER not in stdout:
            problems.append("simple_switch_CLI did not exit successfully")
        if cli_errors:
            problems.append(f"CLI errors: {cli_errors[:3]}")
        if added_entries != expected_entries:
            problems.append(
                f"added {added_entries} of {expected_entries} entries"
            )
        if problems:
            failures.append(
                f"{router_name}: {'; '.join(problems)}; "
                f"stdout tail={stdout[-300:]!r}, stderr={stderr[-300:]!r}"
            )

    if failures:
        raise RuntimeError(
            "Leaf-spine P4 rule installation failed:\n"
            + "\n".join(failures)
        )


def start_exercise(
    vslice,
    email,
    macs,
    ips,
    subnets,
    hosts,
    routers,
    faulty_routers,
):
    """Install healthy rules or a concurrent complete-fault set."""

    del email, ips
    global start_time, cached_answer
    start_time = time.time()

    faulty, rule_texts = build_rule_texts(
        macs=macs,
        subnets=subnets,
        hosts=hosts,
        routers=routers,
        faulty_routers=faulty_routers,
    )

    files = _write_rule_files(rule_texts)
    _install_rule_files(routers, files)

    cached_answer = tuple(
        sorted(faulty, key=_numeric_name_key)
    )

    return {
        "faulty_routers": cached_answer,
        "rule_files": files,
        "expected_region_count": expected_region_count(),
        "slice_id": vslice.get_slice_id(),
    }


def finish_exercise(vslice, email, misconfigured_switches):
    del email
    global end_time
    end_time = time.time()

    supplied = normalize_faulty_routers(misconfigured_switches)
    correct = supplied == frozenset(cached_answer or ())

    if correct:
        print("Answer is correct!")
    else:
        print(
            "Answer is incorrect -- update the selected routers "
            "and retry."
        )

    return {
        "correct": correct,
        "slice_id": vslice.get_slice_id(),
        "time": end_time,
    }
