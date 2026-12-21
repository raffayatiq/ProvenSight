#!/usr/bin/env python3
"""Read Crease monitor mirror frames on the analyzer and write SPADE DSL records.

This replaces the scapy-based reader (spade_reader_backup_*.py) and writes exactly the
same records in the same order, so features computed from either are identical. The
original's quirks are kept on purpose (see "Compatibility" below); verify_reader.py
checks the equivalence on a captured pcap.

Why it is faster:
  * frames are read from a raw AF_PACKET socket with a large receive buffer instead of
    scapy's sniff(), which dissected every packet and also kept every packet in memory;
  * the monitor header and the inner headers are decoded with struct;
  * spade_pipe stays open and is written in buffered chunks instead of being opened and
    closed twice per packet;
  * nothing is printed per packet (stdout travels back over SSH to the notebook).

Usage (same arguments as before):
  spade_reader.py <analyzer iface> <monitor id> <port>@<iface> <port>@<iface> ...
  spade_reader.py --pcap FILE <same arguments>     # offline, for verify_reader.py

Compatibility with the original reader:
  * ip.prot is overwritten with the byte 8 bytes after the first 0x86dd found anywhere in
    the frame from the monitor header onward, even for IPv4 packets.
  * For ip.prot 58, icmp_type is the byte 40 bytes after that 0x86dd + 2.
  * tcp_seq_num, tcp_flags and icmp_type are omitted when they are 0.
  * Packets on which the original reader raised an exception (for example ip.prot 6 from
    the quirk above on a packet with no TCP header, or an unknown monitor id) are skipped;
    the original reader would have stopped capturing at that point.
"""
import getopt
import socket
import struct
import sys
import time
from collections import deque
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address

PIPE_PATH = "spade_pipe"
# len, rx_time, mon_id, rx_port_id, res, uid_time, uid_mon, uid_port, time_chk, cma
CMA_HEADER = struct.Struct("!HQHHiQHHHH")
OUTER_LEN = 14 + 40                         # analyzer-facing Ethernet + IPv6 headers
INNER_START = OUTER_LEN + CMA_HEADER.size   # the mirrored frame follows the monitor header
PROT_CMA = 254
IPV6_ETHERTYPE = b"\x86\xdd"
VLAN_ETHERTYPES = (0x8100, 0x88A8)
U16 = struct.Struct("!H")
U32 = struct.Struct("!I")
TCP_PORTS_SEQ = struct.Struct("!HHI")

FLUSH_BYTES = 256 * 1024
FLUSH_SECONDS = 0.1
COUNTER_TTL_SECONDS = 300      # a packet reaches every downstream monitor within milliseconds
RECV_BUFFER_BYTES = 64 * 1024 * 1024
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC = 263, 1, 1
ETH_P_ALL = 0x0003


class Skip(Exception):
    """The original reader raised on this packet; skip it."""


class Reader:
    def __init__(self, monitors, pipe_path=PIPE_PATH):
        self.monitors = monitors
        self.pipe_path = pipe_path
        self.pipe = open(pipe_path, "a")
        self.flows = {}
        self.next_fid = 0
        self.counters = {}
        self.counter_expiry = deque()
        self.pending = []
        self.pending_bytes = 0
        self.last_flush = time.monotonic()
        self.handled = 0
        self.skipped = 0

    # ----- output ---------------------------------------------------------------
    def emit(self, line):
        self.pending.append(line)
        self.pending_bytes += len(line)

    def flush(self):
        if self.pending:
            data = "".join(self.pending)
            self.pending.clear()
            self.pending_bytes = 0
            try:
                self.pipe.write(data)
                self.pipe.flush()
            except BrokenPipeError:
                # SPADE's reporter closed the pipe; reopen (blocks until it is read again).
                self.pipe = open(self.pipe_path, "a")
                self.pipe.write(data)
                self.pipe.flush()
        self.last_flush = time.monotonic()

    def flush_if_due(self):
        if self.pending_bytes >= FLUSH_BYTES or time.monotonic() - self.last_flush >= FLUSH_SECONDS:
            self.flush()

    # ----- per-packet work ----------------------------------------------------------
    def expire_counters(self, now):
        expiry = self.counter_expiry
        while expiry and now - expiry[0][0] > COUNTER_TTL_SECONDS:
            del self.counters[expiry.popleft()[1]]

    def handle(self, frame, now):
        # The original only handled frames where scapy found the monitor header:
        # Ethernet / IPv6 with next header 254 / monitor header / mirrored Ethernet frame.
        if len(frame) < INNER_START + 14 or frame[12:14] != IPV6_ETHERTYPE or frame[20] != PROT_CMA:
            return
        try:
            self._handle(frame, now)
            self.handled += 1
        except Skip:
            self.skipped += 1

    def _handle(self, frame, now):
        (_, rx_time, monitor_id, monitor_iface_id, _, uid_time, uid_mon, uid_port, _, _) = \
            CMA_HEADER.unpack_from(frame, OUTER_LEN)
        uid = f"{uid_mon}-{uid_port}-{uid_time}"

        # Counted before anything that can fail, exactly as the original did.
        counters = self.counters
        count = counters.get(uid, -1) + 1
        if count == 0:
            self.counter_expiry.append((now, uid))
            self.expire_counters(now)
        counters[uid] = count

        size = len(frame) - OUTER_LEN - 16
        epoch = rx_time / 1e9
        timestamp = datetime.fromtimestamp(epoch).strftime("%Y-%m-%d_%H:%M:%S.%f")

        # Mirrored Ethernet frame. eth.type is the first type field, as scapy reported it.
        ether_type = U16.unpack_from(frame, INNER_START + 12)[0]
        if ether_type <= 1500:
            raise Skip      # scapy decoded this as an 802.3 frame; the original raised
        eth_type = hex(ether_type)
        offset, next_type = INNER_START + 14, ether_type
        while next_type in VLAN_ETHERTYPES and len(frame) >= offset + 4:
            next_type = U16.unpack_from(frame, offset + 2)[0]
            offset += 4

        ip_src = ip_dst = ip_prot = None
        l4_offset = l4_prot = None       # where a TCP/UDP header would be, if scapy decoded one
        if next_type == 0x0800 and len(frame) >= offset + 20:
            ip_offset = offset
        elif next_type == 0x86DD and len(frame) >= offset + 40 and frame[offset + 6] == 4 \
                and len(frame) >= offset + 60:
            ip_offset = offset + 40      # IPv4 inside IPv6: scapy's "IP in base" found it first
        else:
            ip_offset = None
        if ip_offset is not None:
            ihl = (frame[ip_offset] & 0x0F) * 4
            ip_prot = frame[ip_offset + 9]
            ip_src = IPv4Address(frame[ip_offset + 12:ip_offset + 16])
            ip_dst = IPv4Address(frame[ip_offset + 16:ip_offset + 20])
            if U16.unpack_from(frame, ip_offset + 6)[0] & 0x1FFF == 0:    # not a later fragment
                l4_offset, l4_prot = ip_offset + ihl, ip_prot
        elif next_type == 0x86DD and len(frame) >= offset + 40:
            ip_prot = frame[offset + 6]
            ip_src = IPv6Address(frame[offset + 8:offset + 24])
            ip_dst = IPv6Address(frame[offset + 24:offset + 40])
            l4_offset, l4_prot = offset + 40, ip_prot
        has_ip = ip_src is not None

        # Original quirk: search the whole frame from the monitor header for 0x86dd.
        idx = frame.find(IPV6_ETHERTYPE, OUTER_LEN)
        if idx >= 0:
            position = idx + 8
            if position >= len(frame):
                raise Skip
            ip_prot = frame[position]

        prot_sport = prot_dport = None
        tcp_seq_num = tcp_flags = icmp_type = None
        if ip_prot == 6:
            if not has_ip or l4_prot != 6 or len(frame) < l4_offset + 20:
                raise Skip
            prot_sport, prot_dport, tcp_seq_num = TCP_PORTS_SEQ.unpack_from(frame, l4_offset)
            tcp_flags = frame[l4_offset + 13]
        elif ip_prot == 17:
            if not has_ip or l4_prot != 17 or len(frame) < l4_offset + 8:
                raise Skip
            prot_sport, prot_dport = struct.unpack_from("!HH", frame, l4_offset)
        elif ip_prot == 58:
            # Same arithmetic as the original, including when no 0x86dd was found (-1).
            icmp_position = (idx if idx >= 0 else OUTER_LEN - 1) + 2 + 40
            if icmp_position >= len(frame):
                raise Skip
            icmp_type = frame[icmp_position]

        ports = self.monitors.get(monitor_id)
        if ports is None:
            raise Skip
        tx_id, rx_id = (1, 2) if monitor_iface_id == 1 else (2, 1)
        try:
            tx_port, rx_port = ports[tx_id], ports[rx_id]
        except KeyError:
            raise Skip

        key = (tx_port, rx_port, ip_src, ip_dst, ip_prot, prot_sport, prot_dport)
        fid = self.flows.get(key)
        if fid is None:
            fid = self.next_fid
            self.next_fid += 1
            self.flows[key] = fid
            self.emit(f"type:Artifact id:{fid} eth.type:{eth_type} ip.src:{ip_src} ip.dst:{ip_dst} "
                      f"ip.prot:{ip_prot} prot.sport:{prot_sport} prot.dport:{prot_dport}\n")

        common = f" pkt_id:{uid} size:{size} time:{timestamp} epoch:{epoch}"
        extra = ""
        if tcp_seq_num:
            extra += f" tcp_seq_num:{tcp_seq_num}"
        if tcp_flags:
            extra += f" tcp_flags:{tcp_flags}"
        if icmp_type:
            extra += f" icmp_type:{icmp_type}"
        extra += f" monitor_id:{monitor_id} monitor_counter:{count}\n"
        self.emit(f"type:Used from:{rx_port} to:{fid}{common}{extra}")
        self.emit(f"type:WasGeneratedBy from:{fid} to:{tx_port}{common}{extra}")


def parse_arguments(argv):
    """Return (pcap path or None, analyzer iface, monitors), writing the monitor records."""
    pcap = None
    if argv[:1] == ["--pcap"]:
        pcap, argv = argv[1], argv[2:]
    _, args = getopt.getopt(argv, "m")
    monitors = {}
    with open(PIPE_PATH, "a") as pipe:
        ana_iface = args[0]
        idx = 1
        monitor = -1
        while idx < len(args):
            iface_parts = args[idx].split("@", 1)
            if len(iface_parts) == 1:
                monitor = args[idx]
                monitors[int(monitor)] = {}
            else:
                iface_id = iface_parts[0]
                node = iface_parts[1].split("-", 1)[0]
                monitors[int(monitor)][int(iface_id)] = iface_parts[1]
                pipe.write(f"type:Agent id:{node}\n")
                pipe.write(f"type:Process id:{iface_parts[1]} monitor_id:{int(monitor)}\n")
                pipe.write(f"type:WasControlledBy from:{iface_parts[1]} to:{node}\n")
            idx += 1
    return pcap, ana_iface, monitors


def read_pcap(path, reader):
    with open(path, "rb") as f:
        header = f.read(24)
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise SystemExit(f"{path}: not a pcap file (write it with tcpdump -w)")
        if struct.unpack(endian + "I", header[20:24])[0] != 1:
            raise SystemExit(f"{path}: not an Ethernet capture")
        record = struct.Struct(endian + "IIII")
        while True:
            record_header = f.read(16)
            if len(record_header) < 16:
                break
            ts_sec, _, captured, _ = record.unpack(record_header)
            reader.handle(f.read(captured), ts_sec)
    reader.flush()


def capture(iface, reader):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, RECV_BUFFER_BYTES)
    except OSError:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECV_BUFFER_BYTES)
    sock.bind((iface, 0))
    # Promiscuous, like scapy's sniff() by default.
    membership = struct.pack("iHH8s", socket.if_nametoindex(iface), PACKET_MR_PROMISC, 0, b"")
    sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, membership)
    sock.settimeout(FLUSH_SECONDS)
    recv, handle, flush_if_due, monotonic = sock.recv, reader.handle, reader.flush_if_due, time.monotonic
    while True:
        try:
            frame = recv(65535)
        except socket.timeout:
            flush_if_due()
            continue
        handle(frame, monotonic())
        flush_if_due()


def main():
    pcap, ana_iface, monitors = parse_arguments(sys.argv[1:])
    reader = Reader(monitors)
    if pcap is not None:
        read_pcap(pcap, reader)
        sys.stderr.write(f"spade_reader: {reader.handled} packets written, {reader.skipped} skipped\n")
        return
    print(f"spade_reader: capturing on {ana_iface} for {len(monitors)} monitors", flush=True)
    capture(ana_iface, reader)


if __name__ == "__main__":
    main()
