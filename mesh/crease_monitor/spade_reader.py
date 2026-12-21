#!/usr/bin/env python3
import enum
import getopt
import sys
from ipaddress import IPv4Address, IPv6Address
from datetime import datetime

from scapy.all import sniff
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrDestOpt, ICMPv6ND_RS, ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA
from scapy.packet import Packet, Raw, bind_layers
from scapy.fields import ShortField, LongField, XShortField, IntField
from scapy.compat import raw

PROT_CMA = 254
CMA_ID = b"\x65\x87"

if __name__ == "__main__":
    # with open("log", "w") as f:
    #     f.write("Logging working 13.\n")

    class CMA(Packet):
        name = "CMA"
        fields_desc = [
            ShortField("len", 0),
            LongField("rx_time", 0),
            ShortField("mon_id", 0),
            ShortField("rx_port_id", 0),
            IntField("res", 0),
            LongField("uid_time", 0),
            ShortField("uid_mon", 0),
            ShortField("uid_port", 0),
            ShortField("time_chk", 0),
            XShortField("cma", CMA_ID)
        ]

    class PktLayers(enum.IntEnum):
        ETHER_O = 0
        IPv6_O = 1
        CMA = 2
        ETHER_I = 3
        IP_I = 4
        PROT_I = 5
        RAW_I = 6

    class Flow:
        def __init__(self, txport, rxport, ip_src, ip_dst, ip_prot, prot_sport, prot_dport):
            self.txport = txport
            self.rxport = rxport
            self.ip_src = ip_src
            self.ip_dst = ip_dst
            self.ip_prot = ip_prot
            self.prot_sport = prot_sport
            self.prot_dport = prot_dport

        def __hash__(self):
            return hash((self.txport, self.rxport, self.ip_src, self.ip_dst, self.ip_prot,
                        self.prot_sport, self.prot_dport))
        
        def __eq__(self, other):
            return (self.txport, self.rxport, self.ip_src, self.ip_dst, self.ip_prot,
                        self.prot_sport, self.prot_dport) == (other.txport, other.rxport, other.ip_src, other.ip_dst, other.ip_prot,
                                                              other.prot_sport, other.prot_dport)

    bind_layers(IPv6, CMA, nh=PROT_CMA)
    bind_layers(CMA, Ether)
    flowptr = 0
    flows = {}
    packet_monitor_counters = {}

    def analyze_packet(pkt: Packet, monitors: dict[int, dict[int, tuple[str, str]]]):
        global flowptr
        global flows
        size = None
        monitor_id = None
        monitor_iface_id = None
        uid = None
        eth_src = None
        eth_dst = None
        eth_type = None
        ip_ver = None
        ip_src = None
        ip_dst = None
        ip_prot = None
        prot_sport = None
        prot_dport = None
        time = None

        tcp_seq_num = None
        tcp_flags = None
        icmp_type = None

        if CMA in pkt:
            # print("Received packet")
            base = pkt['CMA']
            monitor_id = base.mon_id
            monitor_iface_id = base.rx_port_id
            uid = f'{base.uid_mon}-{base.uid_port}-{base.uid_time}'
            
            cnt = packet_monitor_counters.get(uid, -1) + 1   # starts at 0 on first sighting
            packet_monitor_counters[uid] = cnt
            
            # size = base.len - 16
            size = len(base) - 16
            epoch = base.rx_time / 1e9
            time = datetime.fromtimestamp(epoch).strftime("%Y-%m-%d_%H:%M:%S.%f")
            record_monitor_id = True

            h_eth = base['Ether']
            eth_type = hex(h_eth.type)
            h_ip = None
            if IP in base:
                h_ip = base['IP']
                ip_src = IPv4Address(h_ip.src)
                ip_dst = IPv4Address(h_ip.dst)
                ip_prot = h_ip.proto
            elif IPv6 in base:
                h_ip = base['IPv6']
                ip_src = IPv6Address(h_ip.src)
                ip_dst = IPv6Address(h_ip.dst)
                ip_prot = h_ip.nh

            # with open("log", "a") as f:
            #     f.write(f'base is {base}.\n')

            raw_base = raw(base)
            if b'\x86\xdd' in raw_base:
                idx = raw_base.find(b'\x86\xdd')

                ipv6_off = idx + 2
                next_header = raw_base[ipv6_off + 6]
                ip_prot = next_header
            
            # with open("log", "a") as f:
            #     f.write(f'ip_prot is {ip_prot}.\n')

            if ip_prot == 6:
                h_tcp = h_ip['TCP']
                prot_sport = h_tcp.sport
                prot_dport = h_tcp.dport
                tcp_seq_num = int(h_tcp.seq)
                
                # ack_num = int(h_tcp.ack) 
                # flags_str = h_tcp.sprintf("%TCP.flags%") # Incorrect flags, always SYN even if not SYN

                tcp_bytes = raw(h_tcp)
                tcp_flags = tcp_bytes[13]
                
                with open("log", "a") as f:
                    f.write(f"SEQ={tcp_seq_num} raw_FLAGS={tcp_flags}\n")
            elif ip_prot == 17:
                h_tcp = h_ip['UDP']
                prot_sport = h_tcp.sport
                prot_dport = h_tcp.dport
            elif ip_prot == 58:
                eth_type_pos = raw_base.find(b'\x86\xdd')
                ipv6_start = eth_type_pos + 2
                icmp_start = ipv6_start + 40
                icmp_type = raw_base[icmp_start]

            tx_id = None
            rx_id = None
            if monitor_iface_id == 1:
                tx_id = 1
                rx_id = 2
            else:
                tx_id = 2
                rx_id = 1
            tx_port = monitors[monitor_id][tx_id]
            rx_port = monitors[monitor_id][rx_id]
            thisflow = Flow(tx_port, rx_port, ip_src, ip_dst, ip_prot, prot_sport, prot_dport)
            flowhash = hash(thisflow)
            fid = None
            if flowhash in flows:
                fid = flows[flowhash]
                # print(f'Previous flow {fid}')
            else:
                fid = flowptr
                flowptr += 1
                flows[flowhash] = fid

                # if uid not in packet_monitor_counters:
                #     packet_monitor_counters[uid] = 0

                # packet_monitor_counters[uid] += 1
                
                # print(f'New flow {fid}')
                with open("spade_pipe", 'a') as pipe:
                    print(f'echo type:Artifact id:{fid} eth.type:{eth_type} ip.src:{ip_src} ip.dst:{ip_dst} ip.prot:{ip_prot} prot.sport:{prot_sport} prot.dport:{prot_dport} >> /tmp/spade_pipe')
                    pipe.write(f'type:Artifact id:{fid} eth.type:{eth_type} ip.src:{ip_src} ip.dst:{ip_dst} ip.prot:{ip_prot} prot.sport:{prot_sport} prot.dport:{prot_dport}\n')
            # print('Writing spade edges')
            with open("spade_pipe", 'a') as pipe:
                edge_used_from = f'type:Used from:{rx_port} to:{fid} pkt_id:{uid} size:{size} time:{time} epoch:{epoch}'
                edge_generated_by = f'type:WasGeneratedBy from:{fid} to:{tx_port} pkt_id:{uid} size:{size} time:{time} epoch:{epoch}'
                
                if tcp_seq_num:
                    edge_used_from += f' tcp_seq_num:{tcp_seq_num}'
                    edge_generated_by += f' tcp_seq_num:{tcp_seq_num}'

                if tcp_flags:
                    edge_used_from += f' tcp_flags:{tcp_flags}'
                    edge_generated_by += f' tcp_flags:{tcp_flags}'

                if icmp_type:
                    edge_used_from += f' icmp_type:{icmp_type}'
                    edge_generated_by += f' icmp_type:{icmp_type}'

                if record_monitor_id:
                    edge_used_from += f' monitor_id:{monitor_id}'
                    edge_generated_by += f' monitor_id:{monitor_id}'

                edge_used_from += f' monitor_counter:{packet_monitor_counters[uid]}'
                edge_generated_by += f' monitor_counter:{packet_monitor_counters[uid]}'
                
                
                print('echo ' + edge_used_from + ' >> /tmp/spade_pipe')
                pipe.write(edge_used_from + '\n')
                print('echo ' + edge_generated_by + ' >> /tmp/spade_pipe')
                pipe.write(edge_generated_by + '\n')

    optpairs, args = getopt.getopt(sys.argv[1:], "m")
    monitors = {}
    ana_iface = ""
    with open("spade_pipe", 'a') as pipe:
        ana_iface = args[0]
        idx = 1
        id = -1
        while idx < len(args):
            iface_parts = args[idx].split('@', 1)
            if len(iface_parts) == 1:
                id = args[idx]
                monitors[int(id)] = {}
            else:
                iface_id = iface_parts[0]
                node = iface_parts[1].split('-', 1)[0]
                monitors[int(id)][int(iface_id)] = iface_parts[1]

                print(f'echo type:Agent id:{node} >> /tmp/spade_pipe\n')
                pipe.write(f'type:Agent id:{node}\n')
                print(f'echo type:Process id:{iface_parts[1]} >> /tmp/spade_pipe\n')
                pipe.write(f'type:Process id:{iface_parts[1]} monitor_id:{int(id)}\n')
                print(f'echo type:WasControlledBy from:{iface_parts[1]} to:{node} >> /tmp/spade_pipe\n')
                pipe.write(f'type:WasControlledBy from:{iface_parts[1]} to:{node}\n')
            idx += 1
    # print("MONITORS ", monitors)
    # pipe.write("MONITORS ", monitors)
    # print(ana_iface)
    sniff(prn=lambda x: analyze_packet(x, monitors), iface=ana_iface)