#!/usr/bin/env python3
"""Check that a new spade_reader.py writes exactly the same records as the original.

Runs both readers offline on the same capture of monitor mirror frames, compares their
spade_pipe output byte for byte, and reports how long each took.

On the analyzer, while experiment traffic is flowing:
  sudo timeout 60 tcpdump -i <analyzer iface> -s 0 -w /tmp/reader_test.pcap 'ip6 proto 254'
  python3 verify_reader.py ORIGINAL_READER NEW_READER /tmp/reader_test.pcap <reader arguments>

<reader arguments> are the live reader's arguments: vslice.monitor_string (the analyzer
interface followed by the monitor ids and their ports). The original reader needs scapy.
"""
import os
import subprocess
import sys
import tempfile
import time

# Runs the original reader with scapy's sniff() replaced by a loop over the pcap. If the
# original raises on a packet (live, that stopped capture), the loop moves on so the rest
# can still be compared; the new reader skips those packets.
ORIGINAL_BOOTSTRAP = r'''
import runpy, sys
import scapy.all
from scapy.utils import PcapReader

pcap, reader_path, args = sys.argv[1], sys.argv[2], sys.argv[3:]
raised = [0]

def offline_sniff(prn=None, iface=None, store=True, **kwargs):
    for packet in PcapReader(pcap):
        try:
            prn(packet)
        except Exception:
            raised[0] += 1

scapy.all.sniff = offline_sniff
sys.argv = [reader_path] + args
try:
    runpy.run_path(reader_path, run_name="__main__")
finally:
    sys.stderr.write(f"original reader raised on {raised[0]} packet(s)\n")
'''


def run(command, workdir):
    start = time.perf_counter()
    result = subprocess.run(command, cwd=workdir, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    elapsed = time.perf_counter() - start
    if result.returncode != 0:
        sys.exit(f"{command[1]} failed:\n{result.stderr}")
    return elapsed, result.stderr.strip()


def main():
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    original, new, pcap = (os.path.abspath(p) for p in sys.argv[1:4])
    reader_args = sys.argv[4:]

    with tempfile.TemporaryDirectory() as original_dir, tempfile.TemporaryDirectory() as new_dir:
        original_time, original_note = run(
            [sys.executable, "-c", ORIGINAL_BOOTSTRAP, pcap, original, *reader_args], original_dir)
        new_time, new_note = run([sys.executable, new, "--pcap", pcap, *reader_args], new_dir)
        with open(os.path.join(original_dir, "spade_pipe"), "rb") as f:
            original_out = f.read()
        with open(os.path.join(new_dir, "spade_pipe"), "rb") as f:
            new_out = f.read()

    original_lines, new_lines = original_out.splitlines(), new_out.splitlines()
    print(f"original reader: {len(original_lines)} records in {original_time:.2f} s ({original_note})")
    print(f"new reader:      {len(new_lines)} records in {new_time:.2f} s ({new_note})")
    if new_time > 0:
        print(f"speed-up: {original_time / new_time:.1f}x")
    if original_out == new_out:
        print("IDENTICAL: the new reader wrote exactly the same records.")
        return
    for number, (a, b) in enumerate(zip(original_lines, new_lines), start=1):
        if a != b:
            print(f"DIFFERENT at record {number}:\n  original: {a.decode(errors='replace')}\n"
                  f"  new:      {b.decode(errors='replace')}")
            break
    else:
        print(f"DIFFERENT: one output is a prefix of the other "
              f"({len(original_lines)} vs {len(new_lines)} records).")
    sys.exit(1)


if __name__ == "__main__":
    main()
