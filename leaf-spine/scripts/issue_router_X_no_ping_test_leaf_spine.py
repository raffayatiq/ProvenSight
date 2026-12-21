"""Single-fault wrapper for the six-BMv2-router 2x4 topology.

All 24 monitored regions receive forwarding rules, while only edge routers
r3--r6 can be selected as faulty.  Rule generation and installation are
shared with the concurrent-fault implementation.
"""

import time

from . import issue_router_X_no_ping_test_leaf_spine_concurrent as concurrent


start_time = None
end_time = None
cached_answer = None

expected_region_count = concurrent.expected_region_count
expected_region_pairs = concurrent.expected_region_pairs


def start_exercise(
    vslice,
    email,
    macs,
    ips,
    subnets,
    hosts,
    routers,
    faulty_router,
):
    """Install one r3--r6 fault, or healthy rules for 0/99."""

    global start_time, cached_answer
    start_time = time.time()

    faulty = concurrent.normalize_faulty_routers(faulty_router)
    if len(faulty) > 1:
        raise ValueError(
            "The single-fault script accepts at most one of r3--r6; "
            "use the concurrent leaf-spine script for combinations."
        )

    result = concurrent.start_exercise(
        vslice=vslice,
        email=email,
        macs=macs,
        ips=ips,
        subnets=subnets,
        hosts=hosts,
        routers=routers,
        faulty_routers=faulty,
    )

    cached_answer = (
        result["faulty_routers"][0]
        if result["faulty_routers"]
        else None
    )

    return result


def finish_exercise(vslice, email, misconfigured_switch):
    del email
    global end_time
    end_time = time.time()

    if misconfigured_switch is None:
        supplied = None
    else:
        value = str(misconfigured_switch).strip().lower()
        if value in ("", "none", "healthy", "baseline", "0", "99"):
            supplied = None
        else:
            supplied = (
                value
                if value.startswith("r")
                else f"r{int(value)}"
            )

    correct = supplied == cached_answer

    if correct:
        print("Answer is correct!")
    else:
        print(
            "Answer is incorrect -- update the selected router "
            "and retry."
        )

    return {
        "correct": correct,
        "slice_id": vslice.get_slice_id(),
        "time": end_time,
    }
