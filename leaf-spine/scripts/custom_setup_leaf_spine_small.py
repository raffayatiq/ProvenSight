"""Provision the monitored 2x4 leaf-spine with BMv2 r1 and r2.

``r1`` and ``r2`` are BMv2 routers.  Each has an internal, unmonitored
network namespace that generates source traffic::

                src-r1                  src-r2
                   |                      |
                  r1                     r2
                  / | \\ \\              / | \\ \\
                 /  |  \\  \\            /  |  \\  \\
                r3  r4  r5  r6        r3  r4  r5  r6
                |   |   |   |         (shared forwarding routers)
                h1  h2  h3  h4

Each source router has four monitored external interfaces:

* source p0 -> r3
* source p1 -> r4
* source p2 -> r5
* source p3 -> r6

Each edge router has three monitored BMv2 ports:

* p0 -> source router r1
* p1 -> source router r2
* p2 -> its receiver host h1--h4

The internal source namespaces use BMv2 port 4 on r1/r2.  Because this veth
is not a FABRIC monitored network, the monitor layout remains exactly twelve
links and the region layout remains exactly 24 regions.
"""

from concurrent import futures
from ipaddress import IPv4Address, IPv4Network
from time import sleep

from fabrictestbed_extensions.fablib.fablib import (
    FablibManager as fablib_manager,
)

from . import custom_setup
from .leaf_spine_small_spec import (
    EDGE_ROUTER_NAMES,
    MONITORED_ROUTER_PORTS,
    RECEIVER_HOST_NAMES,
    ROUTER_NAMES,
    SOURCE_GATEWAY_IPS,
    SOURCE_INTERNAL_PORT,
    SOURCE_NAMESPACE_INTERFACES,
    SOURCE_NAMESPACE_LINK_IPS,
    SOURCE_NAMESPACE_LINK_PREFIX,
    SOURCE_NAMESPACE_MACS,
    SOURCE_NAMESPACE_NAMES,
    SOURCE_ROUTER_NAMES,
    SOURCE_SWITCH_INTERFACES,
    SOURCE_SWITCH_PORT_MACS,
)


SOURCE_HOST_NAMES = SOURCE_ROUTER_NAMES
HOST_NAMES = RECEIVER_HOST_NAMES

# List order is significant: macs[node][n] is the MAC for port n.
HOST_PORTS = {
    receiver_name: ("p0",)
    for receiver_name in RECEIVER_HOST_NAMES
}
ROUTER_PORTS = MONITORED_ROUTER_PORTS

# (network name, endpoint A, endpoint B), endpoint = (node, port).
SOURCE_ROUTER_LINKS = tuple(
    (
        f"{source_name}_{router_name}",
        (source_name, f"p{router_index}"),
        (router_name, f"p{source_index}"),
    )
    for source_index, source_name in enumerate(SOURCE_ROUTER_NAMES)
    for router_index, router_name in enumerate(EDGE_ROUTER_NAMES)
)
RECEIVER_ROUTER_LINKS = tuple(
    (
        f"{receiver_name}_{router_name}",
        (receiver_name, "p0"),
        (router_name, "p2"),
    )
    for receiver_name, router_name in zip(
        RECEIVER_HOST_NAMES,
        EDGE_ROUTER_NAMES,
    )
)
TOPOLOGY_LINKS = SOURCE_ROUTER_LINKS + RECEIVER_ROUTER_LINKS


def _receiver_octet(router_index):
    # h1--h4 use 11--14.0.1.0/24.
    return 11 + router_index


def _source_octet(source_index, router_index):
    # r1 uses 21--24.0.1.0/24; r2 uses 31--34.0.1.0/24.
    return 21 + (10 * source_index) + router_index


IPS = {
    source_name: [
        IPv4Address(
            f"{_source_octet(source_index, router_index)}.0.1.11"
        )
        for router_index in range(len(EDGE_ROUTER_NAMES))
    ]
    for source_index, source_name in enumerate(SOURCE_HOST_NAMES)
}
IPS.update({
    receiver_name: [
        IPv4Address(f"{_receiver_octet(router_index)}.0.1.11")
    ]
    for router_index, receiver_name in enumerate(RECEIVER_HOST_NAMES)
})
IPS.update({
    router_name: [
        IPv4Address(f"{_source_octet(0, router_index)}.0.1.1"),
        IPv4Address(f"{_source_octet(1, router_index)}.0.1.1"),
        IPv4Address(f"{_receiver_octet(router_index)}.0.1.1"),
    ]
    for router_index, router_name in enumerate(EDGE_ROUTER_NAMES)
})

SUBNETS = {
    source_name: [
        IPv4Network(
            f"{_source_octet(source_index, router_index)}.0.1.0/24"
        )
        for router_index in range(len(EDGE_ROUTER_NAMES))
    ]
    for source_index, source_name in enumerate(SOURCE_HOST_NAMES)
}
SUBNETS.update({
    receiver_name: [
        IPv4Network(f"{_receiver_octet(router_index)}.0.1.0/24")
    ]
    for router_index, receiver_name in enumerate(RECEIVER_HOST_NAMES)
})
SUBNETS.update({
    router_name: [
        IPv4Network(f"{_source_octet(0, router_index)}.0.1.0/24"),
        IPv4Network(f"{_source_octet(1, router_index)}.0.1.0/24"),
        IPv4Network(f"{_receiver_octet(router_index)}.0.1.0/24"),
    ]
    for router_index, router_name in enumerate(EDGE_ROUTER_NAMES)
})

# Gateway entries align with HOST_PORTS, IPS, and SUBNETS for each host.
GATEWAYS = {
    source_name: [
        SOURCE_GATEWAY_IPS[source_name]
        for _ in EDGE_ROUTER_NAMES
    ]
    for source_name in SOURCE_HOST_NAMES
}
GATEWAYS.update({
    receiver_name: [
        IPv4Address(f"{_receiver_octet(router_index)}.0.1.1")
    ]
    for router_index, receiver_name in enumerate(RECEIVER_HOST_NAMES)
})

DEFAULT_AVOID_SITES = ("NEWY", "CIEN", "ATLA", "EDC", "SEAT")
TOPOLOGY_TAG = "leaf-spine-bmv2-sources-2x4-v2"
REMOTE_SUCCESS_MARKER = "__LEAF_SPINE_SETUP_SUCCESS__"

# Crease Monitor v0.6.1 exits with "Cannot init replay mbuf pool: Invalid
# argument" at its default replay size (-r 128); 1024 works.
MONITOR_REPLAY_SIZE = 1024
# Matches the monitor process itself, not sudo or the shell that starts it.
MONITOR_PROCESS_PATTERN = "'^\\./\\.crease/dpdk-crease_monitor'"


def _component_name(node_name, port_name):
    return f"{node_name}{port_name}"


def _validate_topology_definition():
    """Reject duplicate or missing endpoints before reserving resources."""

    endpoints = [
        endpoint
        for _, endpoint_a, endpoint_b in TOPOLOGY_LINKS
        for endpoint in (endpoint_a, endpoint_b)
    ]

    duplicates = sorted(
        endpoint
        for endpoint in set(endpoints)
        if endpoints.count(endpoint) > 1
    )
    if duplicates:
        raise RuntimeError(f"Topology reuses endpoints: {duplicates}")

    expected = {
        (host_name, port_name)
        for host_name, port_names in HOST_PORTS.items()
        for port_name in port_names
    }
    expected.update({
        (router_name, port_name)
        for router_name, port_names in ROUTER_PORTS.items()
        for port_name in port_names
    })

    actual = set(endpoints)
    if actual != expected:
        raise RuntimeError(
            "Topology endpoint mismatch: "
            f"missing={sorted(expected - actual)}, "
            f"extra={sorted(actual - expected)}"
        )

    network_names = [
        network_name
        for network_name, _, _ in TOPOLOGY_LINKS
    ]
    if len(network_names) != len(set(network_names)):
        raise RuntimeError("Topology contains duplicate network names")

    return True


def _add_manual_interface(node, node_name, port_name):
    interface = node.add_component(
        model="NIC_Basic",
        name=_component_name(node_name, port_name),
    ).get_interfaces()[0]
    interface.set_mode("manual")
    return interface


def _get_interface(node, node_name, port_name):
    return node.get_component(
        name=_component_name(node_name, port_name)
    ).get_interfaces()[0]


def _reservation_errors(vslice):
    return {
        entry["sliver"].get_name(): entry["notice"]
        for entry in vslice.get_error_messages()
    }


def _build_topology(
    vslice,
    site,
    with_analyzer,
    host_cores,
    host_ram,
    host_disk,
    switch_disk,
    monitor_disk,
    monitor_cores,
    host_image,
    switch_image,
):
    _validate_topology_definition()
    interfaces = {}

    if with_analyzer:
        vslice.add_analyzer(site=site)

    for host_name in HOST_NAMES:
        host = vslice.add_node(
            name=host_name,
            site=site,
            cores=host_cores,
            ram=host_ram,
            disk=host_disk,
            image=host_image,
        )

        for port_name in HOST_PORTS[host_name]:
            interfaces[(host_name, port_name)] = _add_manual_interface(
                host,
                host_name,
                port_name,
            )

    for router_name in ROUTER_NAMES:
        router = vslice.add_node(
            name=router_name,
            site=site,
            cores=host_cores,
            ram=host_ram,
            disk=switch_disk,
            image=switch_image,
        )

        for port_name in ROUTER_PORTS[router_name]:
            interfaces[(router_name, port_name)] = _add_manual_interface(
                router,
                router_name,
                port_name,
            )

    for network_name, endpoint_a, endpoint_b in TOPOLOGY_LINKS:
        link_interfaces = [
            interfaces[endpoint_a],
            interfaces[endpoint_b],
        ]
        if with_analyzer:
            # Each monitored link gets its own monitor VM on the crease image.
            vslice.add_monitored_l2network(
                name=network_name,
                interfaces=link_interfaces,
                cores=monitor_cores,
                disk=monitor_disk,
            )
        else:
            vslice.add_l2network(
                name=network_name,
                interfaces=link_interfaces,
            )

    vslice.submit()


def _get_nodes_and_macs(vslice):
    hosts = {}
    routers = {}
    macs = {}

    print("Retrieving receiver hosts")
    for host_name in HOST_NAMES:
        host = vslice.get_node(name=host_name)
        hosts[host_name] = host
        macs[host_name] = [
            _get_interface(host, host_name, port_name).get_mac()
            for port_name in HOST_PORTS[host_name]
        ]

    print("Retrieving BMv2 routers")
    for router_name in ROUTER_NAMES:
        router = vslice.get_node(name=router_name)
        routers[router_name] = router
        macs[router_name] = [
            _get_interface(router, router_name, port_name).get_mac()
            for port_name in ROUTER_PORTS[router_name]
        ]

    # Compatibility aliases: experiment code executes source namespace
    # commands through hosts["r1"] and hosts["r2"], while the same FABlib
    # nodes are also BMv2 routers.
    hosts.update({
        source_name: routers[source_name]
        for source_name in SOURCE_ROUTER_NAMES
    })

    return hosts, routers, macs


def _wait_for_jobs(jobs, label):
    total = len(jobs)

    for completed, job in enumerate(
        futures.as_completed(jobs),
        start=1,
    ):
        job.result()
        print(f"{completed}/{total} {label} finished")


def _capture_result(result):
    """Normalize FABlib execute/execute_thread return values."""

    if isinstance(result, tuple):
        stdout = result[0] or ""
        stderr = result[1] or ""
    else:
        stdout = "" if result is None else str(result)
        stderr = ""

    return str(stdout), str(stderr)


def _checked_command(command):
    """Wrap a remote shell command with a marker emitted only on success."""

    return (
        "set -e; "
        f"{command}; "
        f"printf '\\n{REMOTE_SUCCESS_MARKER}\\n'"
    )


def _wait_for_checked_jobs(named_jobs, label):
    """Wait for remote commands and reject silent nonzero-shell failures."""

    failures = []
    total = len(named_jobs)

    for completed, (node_name, job) in enumerate(
        (
            (node_name, job)
            for node_name, job in named_jobs.items()
        ),
        start=1,
    ):
        try:
            stdout, stderr = _capture_result(job.result())
        except Exception as error:
            failures.append(f"{node_name}: execution error: {error!r}")
        else:
            if REMOTE_SUCCESS_MARKER not in stdout:
                failures.append(
                    f"{node_name}: stdout={stdout!r}, stderr={stderr!r}"
                )
        print(f"{completed}/{total} {label} finished")

    if failures:
        raise RuntimeError(
            f"Leaf-spine {label} failed:\n"
            + "\n".join(failures)
        )


def _install_tools(hosts, routers):
    print("Installing needed tools")

    install_host_tools = (
        "sudo apt-get update; "
        "sudo apt install -y net-tools iproute2 iputils-ping python3-scapy"
    )
    logging_command = (
        "shopt -s histappend && echo -e "
        "'HISTTIMEFORMAT=\"%T \"\\nHISTFILESIZE=1000000\\n"
        "HISTSIZE=1000000\\nPROMPT_COMMAND=\"history -a\"' "
        ">> /home/ubuntu/.bashrc; echo Done"
    )

    install_jobs = []
    for router_name, router in routers.items():
        commands = [
            "sudo sysctl net.ipv6.conf.all.forwarding=0",
            "sudo sysctl -w net.ipv4.ip_forward=0",
        ]
        if router_name in SOURCE_ROUTER_NAMES:
            commands.append(install_host_tools)
        install_jobs.append(
            router.execute_thread("; ".join(commands))
        )

    install_jobs.extend(
        hosts[host_name].execute_thread(install_host_tools)
        for host_name in RECEIVER_HOST_NAMES
    )

    unique_nodes = {
        **routers,
        **{
            host_name: hosts[host_name]
            for host_name in RECEIVER_HOST_NAMES
        },
    }
    logging_jobs = [
        node.execute_thread(logging_command)
        for node in unique_nodes.values()
    ]

    _wait_for_jobs(install_jobs, "installs")
    _wait_for_jobs(logging_jobs, "logging jobs")
    print("Finished installing needed tools")


def _route_command(subnet, gateway, device_name):
    return (
        f"sudo ip route replace {subnet} "
        f"via {gateway} dev {device_name}"
    )


def _configure_interfaces(hosts, routers, verbose=False):
    """Configure internal sources, receivers, and BMv2 data interfaces."""

    print("Configuring source namespaces and receiver interfaces")
    jobs = {}

    # r1/r2 source traffic originates in an unmonitored namespace connected
    # to BMv2 port 4.  Four /32 aliases preserve the existing per-path source
    # IP API without assigning IP addresses to BMv2-owned physical NICs.
    for source_index, source_name in enumerate(SOURCE_ROUTER_NAMES):
        source = routers[source_name]
        peer_source = SOURCE_ROUTER_NAMES[1 - source_index]
        namespace = SOURCE_NAMESPACE_NAMES[source_name]
        switch_interface = SOURCE_SWITCH_INTERFACES[source_name]
        namespace_interface = SOURCE_NAMESPACE_INTERFACES[source_name]
        gateway = SOURCE_GATEWAY_IPS[source_name]
        link_ip = SOURCE_NAMESPACE_LINK_IPS[source_name]

        commands = [
            (
                "sudo pkill -f -- "
                "'[s]imple_switch .*router-1.json' || true"
            ),
            f"sudo ip netns del {namespace} 2>/dev/null || true",
            f"sudo ip link del {switch_interface} 2>/dev/null || true",
            f"sudo ip netns add {namespace}",
            (
                f"sudo ip link add {switch_interface} type veth "
                f"peer name {namespace_interface}"
            ),
            (
                f"sudo ip link set dev {switch_interface} address "
                f"{SOURCE_SWITCH_PORT_MACS[source_name]}"
            ),
            (
                f"sudo ip link set dev {namespace_interface} address "
                f"{SOURCE_NAMESPACE_MACS[source_name]}"
            ),
            (
                f"sudo ip link set {namespace_interface} "
                f"netns {namespace}"
            ),
            f"sudo ip link set dev {switch_interface} up",
            (
                f"sudo ip netns exec {namespace} "
                "ip link set dev lo up"
            ),
            (
                f"sudo ip netns exec {namespace} "
                f"ip link set dev {namespace_interface} up"
            ),
            (
                f"sudo ip netns exec {namespace} ip address add "
                f"{link_ip}/{SOURCE_NAMESPACE_LINK_PREFIX} "
                f"dev {namespace_interface}"
            ),
        ]
        commands.extend(
            (
                f"sudo ip netns exec {namespace} ip address add "
                f"{source_ip}/32 dev {namespace_interface}"
            )
            for source_ip in IPS[source_name]
        )
        commands.append(
            f"sudo ip netns exec {namespace} ip neigh replace "
            f"{gateway} lladdr {SOURCE_SWITCH_PORT_MACS[source_name]} "
            f"nud permanent dev {namespace_interface}"
        )

        routed_subnets = [
            SUBNETS[receiver_name][0]
            for receiver_name in RECEIVER_HOST_NAMES
        ]
        routed_subnets.extend(SUBNETS[peer_source])
        commands.extend(
            (
                f"sudo ip netns exec {namespace} ip route replace "
                f"{subnet} via {gateway} dev {namespace_interface}"
            )
            for subnet in routed_subnets
        )

        if verbose:
            print(f"{source_name}: " + "; ".join(commands))

        jobs[f"{source_name}-source-namespace"] = source.execute_thread(
            _checked_command("; ".join(commands))
        )

    # Receivers send replies for all r1/r2 source subnets through their one
    # attached forwarding router.
    all_source_subnets = tuple(
        subnet
        for source_name in SOURCE_HOST_NAMES
        for subnet in SUBNETS[source_name]
    )

    for router_index, receiver_name in enumerate(RECEIVER_HOST_NAMES):
        receiver = hosts[receiver_name]
        interface = _get_interface(
            receiver,
            receiver_name,
            "p0",
        )
        interface.ip_addr_add(
            IPS[receiver_name][0],
            SUBNETS[receiver_name][0],
        )

        device_name = interface.get_device_name()
        gateway = GATEWAYS[receiver_name][0]
        router_name = EDGE_ROUTER_NAMES[router_index]
        router_mac = _get_interface(
            routers[router_name],
            router_name,
            "p2",
        ).get_mac()

        commands = [
            f"sudo ip link set dev {device_name} up",
            (
                f"sudo ip route replace "
                f"{SUBNETS[receiver_name][0]} "
                f"dev {device_name}"
            ),
            (
                f"sudo ip neigh replace {gateway} "
                f"lladdr {router_mac} nud permanent "
                f"dev {device_name}"
            ),
        ]
        commands.extend(
            _route_command(
                source_subnet,
                gateway,
                device_name,
            )
            for source_subnet in all_source_subnets
        )

        if verbose:
            print(f"{receiver_name}: " + "; ".join(commands))

        jobs[f"{receiver_name}-receiver"] = receiver.execute_thread(
            _checked_command("; ".join(commands))
        )

    # BMv2 owns every physical router interface; remove stale Linux addresses
    # and leave the links up for simple_switch.
    for router_name, router in routers.items():
        commands = []
        for port_name in ROUTER_PORTS[router_name]:
            device_name = _get_interface(
                router,
                router_name,
                port_name,
            ).get_device_name()
            commands.extend([
                f"sudo ip address flush dev {device_name}",
                f"sudo ip link set dev {device_name} up",
            ])

        if verbose:
            print(f"{router_name}: " + "; ".join(commands))

        jobs[f"{router_name}-bmv2-interfaces"] = router.execute_thread(
            _checked_command("; ".join(commands))
        )

    futures.wait(list(jobs.values()))
    _wait_for_checked_jobs(jobs, "interface configuration")

    print("Finished configuring interfaces")


def setup(
    email,
    site=None,
    with_analyzer=False,
    with_logging=True,
    verbose=False,
    do_install=False,
    conf_ifaces=False,
    avoid_sites=None,
    slice_name=None,
):
    """Create or retrieve the two-source/four-forwarder FABRIC slice."""

    custom_setup.check_email(email)
    _validate_topology_definition()
    avoid_sites = list(avoid_sites or ())

    if slice_name is None:
        suffix = (
            f"{TOPOLOGY_TAG}-crinkle"
            if with_analyzer
            else f"{TOPOLOGY_TAG}-traditional"
        )
        slice_name = f"{email}:{suffix}"

    host_cores = 2
    host_ram = 2
    host_disk = 10
    # crease_ubuntu_22 is 13.4 GB, so 10 GB disks are rejected at reservation.
    # Routers get extra room for the BMv2 log (~/switch.log) during long runs.
    switch_disk = 30
    monitor_disk = 20
    # The monitor program FABlib downloads (Crease Monitor v0.6.1) exits with
    # "Not enough cores, have 2, need at least 4" on FABlib's 2-core default.
    monitor_cores = 4
    host_image = "default_ubuntu_22"
    switch_image = "crease_ubuntu_22"

    fablib = fablib_manager()
    build_slice = False

    try:
        if with_analyzer:
            vslice = fablib.get_crinkle_slice(name=slice_name)
        else:
            vslice = fablib.get_slice(name=slice_name)

        print(f"Retrieved existing six-router leaf-spine: {slice_name}")
        print(
            "Use do_install=True to reinstall tools or "
            "conf_ifaces=True to reconfigure interfaces."
        )
    except Exception as error:
        print(
            f"Slice retrieval failed ({error!r}); "
            f"creating {slice_name}"
        )

        if with_analyzer:
            vslice = fablib.new_crinkle_slice(name=slice_name)
        else:
            vslice = fablib.new_slice(name=slice_name)

        print(f"Building new six-router leaf-spine: {slice_name}")
        build_slice = True

    if build_slice and site is None:
        site = vslice.get_fablib_manager().get_random_site(
            avoid=[
                *DEFAULT_AVOID_SITES,
                *avoid_sites,
            ]
        )

    config = fablib.get_config()
    user_info = fablib.get_user_info()
    initial_data = {
        "type": "initial_submit",
        "email": email,
        "fablib_email": user_info["email"],
        "uuid": user_info["uuid"],
        "new-slice": build_slice,
        "fablib_ver": config["fablib_version"],
        "project_id": config["project_id"],
        "project_name": config["project_name"],
        "site": site,
        "with_crinkle": bool(with_analyzer),
        "topology": TOPOLOGY_TAG,
    }
    custom_setup.ping_server(initial_data)

    if build_slice:
        try:
            _build_topology(
                vslice=vslice,
                site=site,
                with_analyzer=with_analyzer,
                host_cores=host_cores,
                host_ram=host_ram,
                host_disk=host_disk,
                switch_disk=switch_disk,
                monitor_disk=monitor_disk,
                monitor_cores=monitor_cores,
                host_image=host_image,
                switch_image=switch_image,
            )

            errors = _reservation_errors(vslice)
            if any(errors.values()):
                raise RuntimeError(
                    f"Reservation failed: {errors}"
                )

            custom_setup.ping_server({
                "type": "submit_successful",
                "email": email,
                "fablib_email": user_info["email"],
                "slice_id": vslice.get_slice_id(),
                "site": site,
                "topology": TOPOLOGY_TAG,
            })
        except Exception as error:
            errors = _reservation_errors(vslice)
            custom_setup.ping_server({
                "type": "submit_failed",
                "email": email,
                "fablib_email": user_info["email"],
                "slice_id": vslice.get_slice_id(),
                "site": site,
                "errors": errors,
                "exception": repr(error),
                "topology": TOPOLOGY_TAG,
            })
            raise

    hosts, routers, macs = _get_nodes_and_macs(vslice)

    if build_slice or do_install:
        _install_tools(hosts, routers)

    if build_slice or conf_ifaces:
        _configure_interfaces(
            hosts,
            routers,
            verbose=verbose,
        )

    if with_logging:
        custom_setup.initialize_logging()

    return {
        "slice": vslice,
        "macs": macs,
        "ips": IPS,
        "subnets": SUBNETS,
        "gateways": GATEWAYS,
        "routers": routers,
        "hosts": hosts,
        "source_hosts": {
            name: hosts[name]
            for name in SOURCE_HOST_NAMES
        },
        "receiver_hosts": {
            name: hosts[name]
            for name in RECEIVER_HOST_NAMES
        },
        "source_host_names": SOURCE_HOST_NAMES,
        "source_namespace_names": SOURCE_NAMESPACE_NAMES,
        "receiver_host_names": RECEIVER_HOST_NAMES,
        "host_ports": HOST_PORTS,
        "router_ports": ROUTER_PORTS,
        "links": TOPOLOGY_LINKS,
        "slice_name": slice_name,
        "topology": TOPOLOGY_TAG,
    }


def start_switches(routers):
    """Compile and start BMv2 on r1--r6."""

    if set(routers) != set(ROUTER_NAMES):
        raise ValueError(
            f"Expected BMv2 routers {ROUTER_NAMES}, "
            f"got {tuple(routers)}"
        )

    jobs = {}

    for router_name in ROUTER_NAMES:
        router = routers[router_name]
        port_bindings = []

        for port_name in ROUTER_PORTS[router_name]:
            port_number = int(port_name[1:])
            interface = _get_interface(
                router,
                router_name,
                port_name,
            )
            port_bindings.append(
                f"-i {port_number}@{interface.get_device_name()}"
            )

        if router_name in SOURCE_ROUTER_NAMES:
            port_bindings.append(
                f"-i {SOURCE_INTERNAL_PORT}@"
                f"{SOURCE_SWITCH_INTERFACES[router_name]}"
            )

        router.upload_file(
            "switches/router-1.p4",
            "router-1.p4",
        )
        router.upload_file(
            "switches/router-2.p4",
            "router-2.p4",
        )
        for program_name in ("router-1", "router-2"):
            stdout, stderr = _capture_result(
                router.execute(
                    "p4c --target bmv2 --arch v1model "
                    f"{program_name}.p4 && "
                    f"test -s {program_name}.json && "
                    f"printf '\\n{REMOTE_SUCCESS_MARKER}\\n'"
                )
            )
            if REMOTE_SUCCESS_MARKER not in stdout:
                raise RuntimeError(
                    f"{router_name}: failed to compile {program_name}.p4: "
                    f"stdout={stdout!r}, stderr={stderr!r}"
                )

        # Match the process name, not the command line: this shell's own
        # command line contains the simple_switch launch below, so
        # "pkill -f" would kill the shell before BMv2 starts.
        command = (
            "sudo pkill -x simple_switch || true; "
            "sleep 1; "
            f"nohup sudo simple_switch "
            f"{' '.join(port_bindings)} "
            f"router-1.json "
            f"--log-file ~/switch.log --log-flush -- "
            f"--enable-swap --disable-ra-broadcast "
            f"> ~/simple_switch.stdout 2>&1 & "
            "switch_pid=$!; "
            "sleep 1; "
            "sudo kill -0 ${switch_pid}; "
            f"printf '\\n{REMOTE_SUCCESS_MARKER}\\n'"
        )

        jobs[router_name] = router.execute_thread(
            _checked_command(command)
        )
        print(f"Starting {router_name}")

    sleep(5)
    _wait_for_checked_jobs(jobs, "BMv2 startup")

    process_jobs = {
        router_name: routers[router_name].execute_thread(
            _checked_command("pgrep -x simple_switch >/dev/null")
        )
        for router_name in ROUTER_NAMES
    }
    _wait_for_checked_jobs(process_jobs, "BMv2 process check")
    return jobs


def start_monitors(vslice, replay_size=MONITOR_REPLAY_SIZE, settle_seconds=5):
    """Start every Crinkle monitor and require it to stay running.

    Use this instead of vslice.start_all_monitors(), which starts the monitor
    without a replay size and without nohup, so it either exits at once or
    dies with its SSH session.  Each VM has a single 1 GB hugepage, and a
    crashed start leaves a hugepage file that keeps it in use, so leftovers
    are cleared first.  The arguments come from each monitor's saved
    cmd_args, which FABlib regenerates when a slice is built.
    """

    jobs = {
        monitor.get_name(): monitor.execute_thread(
            _checked_command(
                f"sudo pkill -f {MONITOR_PROCESS_PATTERN} || true; "
                "sleep 1; "
                "sudo rm -f /dev/hugepages/*; "
                "sudo rm -rf /var/run/dpdk/rte; "
                "nohup sudo ./.crease/dpdk-crease_monitor -- "
                f"{monitor.data.cmd_args} -r {replay_size} "
                "> monitor.out 2>&1 & "
                f"sleep {settle_seconds}; "
                f"pgrep -f {MONITOR_PROCESS_PATTERN} >/dev/null"
            )
        )
        for monitor in vslice.monitors.values()
    }
    _wait_for_checked_jobs(jobs, "monitor startup (see ~/monitor.out on a failed monitor)")
    return jobs


ping_server = custom_setup.ping_server
check_email = custom_setup.check_email
initialize_logging = custom_setup.initialize_logging
finalize_and_submit = custom_setup.finalize_and_submit
