"""
Authors: Nolan Cutler, Owen Wickman

PEDL controller for k=4 fat tree Mininet topology.

Implements Priority based Evenly Load Distribution from:
  Pathan et al, Computer Networks 240, 2024

Architecture overview:
  Reactive per flow routing, all IP traffic hits the controller once
  on the first packet, gets routed via PEDL algorithm, then flows
  at line rate on installed rules. ARP is proxied from a static table.
  ICMP is fast pathed without batch delay.

How it improves on ECMP:
  ECMP uses static equal weight groups, traffic is spread randomly.
  PEDL measures actual link utilisation every 2 seconds, computes
  standard deviation of upward link loads for each candidate path,
  and assigns flows to the least loaded path first. Within each 250ms
  batch window, higher priority flows get first pick of the best path,
  so UDP multimedia flows get lower jitter and loss than TCP flows.
"""

import atexit
import math
import os
import signal
import sys

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER,
                                     MAIN_DISPATCHER, set_ev_cls)
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types, ipv4, tcp, udp, arp
from ryu.lib import hub


# topology constants

K    = 4
HALF = K // 2

# flow priority values, higher value means higher priority
# UDP gets priority 2 so multimedia flows get best path first
PRIORITY_TCP = 1
PRIORITY_UDP = 2

# batch window, collect flows for this many seconds then route the whole batch
BATCH_WINDOW_S = 0.250

# flow rule hard timeout in seconds, long enough to outlast any test run
FLOW_TIMEOUT = 0

# link speed in bytes per second, 10 Mbps
LINK_SPEED_BPS = (10 * 1_000_000) / 8

# seconds between port stats polls
MONITOR_INTERVAL = 2

# seconds between layer-level throughput aggregations
TH_INTERVAL = 6

# working load increment per flow in percent of link capacity
# UDP flows use b=5M on 10Mbps links which is 50 percent utilisation
# TCP flows are uncapped and typically reach 70 percent utilisation
WORKING_LOAD_UDP = 50.0
WORKING_LOAD_TCP = 70.0


# DPID encoding helpers, must match final_ft.py encoding

def get_switch_info(dpid):
    # returns layer, pod, switch decoded from a 24 bit DPID
    layer  = (dpid >> 16) & 0xFF
    pod    = (dpid >> 8)  & 0xFF
    switch = (dpid)       & 0xFF
    return layer, pod, switch


def make_dpid_int(layer, pod, switch):
    return (layer << 16) | (pod << 8) | switch


# static ARP table for all hosts in k=4 fat tree

def build_ip_to_mac(k):
    half  = k // 2
    table = {}
    for pod in range(1, k + 1):
        for edge in range(1, half + 1):
            for host in range(1, half + 1):
                ip  = f"10.{pod}.{edge}.{host}"
                mac = f"00:00:01:{pod:02x}:{edge:02x}:{host:02x}"
                table[ip] = mac
    return table


# path enumeration, returns all candidate upward path descriptors
# each descriptor is a list of (dpid, out_port) covering only upward hops
# downward hops are deterministic and added later in build_full_path
#
# same edge, no upward hops needed, returns one empty descriptor
# same pod different edge, two candidates one per agg switch
# cross pod, four candidates one per agg and core uplink combination

def enumerate_upward_paths(src_pod, src_edge, dst_pod, dst_edge):
    paths = []

    if src_pod == dst_pod and src_edge == dst_edge:
        # same edge delivery, no upward hops
        return [[]]

    if src_pod == dst_pod:
        # same pod, edge can go up to agg 1 or agg 2
        for agg_idx in range(1, HALF + 1):
            edge_up_port = HALF + agg_idx
            paths.append([
                (make_dpid_int(0, src_pod, src_edge), edge_up_port),
            ])
        return paths

    # cross pod, edge choice and agg uplink choice both matter
    for agg_idx in range(1, HALF + 1):
        edge_up_port = HALF + agg_idx
        agg_dpid     = make_dpid_int(1, src_pod, agg_idx)
        for core_link_idx in range(1, HALF + 1):
            agg_up_port = HALF + core_link_idx
            core_idx    = (agg_idx - 1) * HALF + core_link_idx
            paths.append([
                (make_dpid_int(0, src_pod, src_edge), edge_up_port),
                (agg_dpid,                            agg_up_port),
            ])
    return paths


# builds the complete hop list from src edge switch to dst edge switch
# takes the chosen upward descriptor and appends deterministic downward hops

def build_full_path(src_pod, src_edge, src_host,
                    dst_pod, dst_edge, dst_host,
                    upward_path):
    full = []

    if src_pod == dst_pod and src_edge == dst_edge:
        # same edge, one hop directly to host port
        full.append((make_dpid_int(0, src_pod, src_edge), dst_host))
        return full

    # add all upward hops from the chosen descriptor
    full.extend(upward_path)

    if src_pod == dst_pod:
        # same pod, agg routes down to dst edge then dst edge to host
        edge_up_port  = upward_path[0][1]
        agg_idx       = edge_up_port - HALF
        agg_dpid      = make_dpid_int(1, src_pod, agg_idx)
        full.append((agg_dpid, dst_edge))
        full.append((make_dpid_int(0, dst_pod, dst_edge), dst_host))
        return full

    # cross pod
    # upward_path is [(edge_dpid, p_e), (agg_dpid, p_a)]
    edge_up_port  = upward_path[0][1]
    agg_idx       = edge_up_port - HALF
    agg_up_port   = upward_path[1][1]
    core_link     = agg_up_port - HALF
    core_idx      = (agg_idx - 1) * HALF + core_link
    core_dpid     = make_dpid_int(2, 0, core_idx)

    # core routes to dst pod, port number equals pod number
    full.append((core_dpid, dst_pod))

    # fat tree wiring, core_idx determines which dst agg receives the packet
    # cores 1 and 2 connect to agg 1 in each pod
    # cores 3 and 4 connect to agg 2 in each pod
    # so dst_agg_idx equals the src side agg_idx choice
    dst_agg_dpid = make_dpid_int(1, dst_pod, agg_idx)
    full.append((dst_agg_dpid, dst_edge))
    full.append((make_dpid_int(0, dst_pod, dst_edge), dst_host))

    return full


# SD computation, implements Equation 8 from the paper
# computes standard deviation of upward link loads for one candidate path
# lower SD means more balanced load, preferred by the algorithm

def compute_upward_sd(upward_path, link_load):
    if not upward_path:
        return 0.0

    loads = [link_load.get(dpid, {}).get(port, 0.0)
             for dpid, port in upward_path]

    n        = len(loads)
    mean     = sum(loads) / n
    variance = sum((l - mean) ** 2 for l in loads) / n
    return math.sqrt(variance)


# PEDL controller

class PEDLController(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PEDLController, self).__init__(*args, **kwargs)

        self.ip_to_mac          = build_ip_to_mac(K)
        self.connected_switches = {}

        # batch state
        # pending_batch collects flows until the 250ms window fires
        # next_batch holds flows that arrive while a batch is being processed
        # processing flag prevents concurrent batch execution
        self.pending_batch  = []
        self.processing     = False
        self.next_batch     = []

        # link load tracking
        # polled_load is updated every MONITOR_INTERVAL seconds from port stats
        # working_load is a per batch snapshot of polled_load, mutated as
        # flows are assigned so each flow in a batch sees updated load state
        self.polled_load  = {}
        self.working_load = {}

        # flow cache prevents re batching duplicate packet ins for active flows
        # TCP key is (src_ip, dst_ip, proto, src_port, dst_port)
        # UDP key is (src_ip, dst_ip, proto, dst_port) since src port varies
        self.installed_flows = set()

        # raw byte counters used to compute deltas between poll intervals
        self.prev_port_stats = {}

        # switch_stats snapshots for TH_INTERVAL aggregation
        self.switch_stats      = {}
        self.prev_switch_stats = {}
        self.th_prev_stats     = {}

        # fairness and throughput - accumulate over entire simulation
        self.layer_jain_vals   = {0: [], 1: []}
        self.layer_throughputs = {0: {3: [], 4: []}, 1: {3: [], 4: []}}
        self.log_name = os.getenv("LOG_NAME", "run")

        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        atexit.register(self._write_final_stats)

        self.monitor_thread = hub.spawn(self._monitor_loop)
        self.batch_timer    = hub.spawn(self._batch_window_loop)
        self.th_monitor     = hub.spawn(self._monitor_throughput)
    # switch lifecycle

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp             = ev.msg.datapath
        dpid           = dp.id
        layer, pod, sw = get_switch_info(dpid)

        self.connected_switches[dpid] = dp
        self.logger.info(
            "Switch connected: dpid=0x%x  layer=%d (%s)  pod=%d  sw=%d  [%d/20 connected]",
            dpid, layer,
            {0: 'edge', 1: 'agg', 2: 'core'}.get(layer, '?'),
            pod, sw, len(self.connected_switches)
        )

        # install table miss rule to send all unmatched packets to controller
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        match  = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER,
                                          ofp.OFPCML_NO_BUFFER)]
        self._add_flow(dp, 0, 0, match, actions)

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def switch_dead_handler(self, ev):
        dp = ev.datapath
        if dp.id is not None:
            self.connected_switches.pop(dp.id, None)
            self.logger.warning(
                "Switch DISCONNECTED: dpid=0x%x  remaining=%d/20",
                dp.id, len(self.connected_switches)
            )

    # flow rule installation helpers

    def _add_flow(self, dp, hard_timeout, priority, match, actions,
                  buffer_id=None):
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        inst   = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS,
                                               actions)]
        kwargs = dict(datapath=dp, priority=priority,
                      hard_timeout=hard_timeout,
                      match=match, instructions=inst)
        if buffer_id is not None:
            kwargs['buffer_id'] = buffer_id
        dp.send_msg(parser.OFPFlowMod(**kwargs))

    def _install_path(self, full_path, flow_key):
        # installs one flow rule at every switch along the path
        # TCP rules match on full 5 tuple
        # UDP rules match on src ip, dst ip, proto, and dst port
        # since iperf UDP always uses dst port 5001 this is unambiguous
        proto    = flow_key['proto']
        src_ip   = flow_key['src_ip']
        dst_ip   = flow_key['dst_ip']
        src_port = flow_key['src_port']
        dst_port = flow_key['dst_port']

        for dpid, out_port in full_path:
            dp = self.connected_switches.get(dpid)
            if dp is None:
                self.logger.warning(
                    "_install_path: dpid 0x%x not connected", dpid)
                continue

            parser  = dp.ofproto_parser
            actions = [parser.OFPActionOutput(out_port)]

            if proto == 6 and src_port is not None:
                match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=src_ip, ipv4_dst=dst_ip,
                    ip_proto=proto,
                    tcp_src=src_port, tcp_dst=dst_port,
                )
            elif proto == 17 and dst_port is not None:
                # match on dst port only, src port varies per iperf packet
                match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=src_ip, ipv4_dst=dst_ip,
                    ip_proto=proto,
                    udp_dst=dst_port,
                )
            else:
                match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=src_ip, ipv4_dst=dst_ip,
                    ip_proto=proto,
                )
            self._add_flow(dp, FLOW_TIMEOUT, 5, match, actions)

    # ARP proxy
    # responds to ARP requests from the static ip to mac table
    # avoids flooding which would pollute the batch system with ICMP

    def _handle_arp(self, datapath, in_port, pkt):
        ofp      = datapath.ofproto
        parser   = datapath.ofproto_parser
        arp_pkt  = pkt.get_protocol(arp.arp)
        eth_pkt  = pkt.get_protocols(ethernet.ethernet)[0]

        if arp_pkt.opcode != arp.ARP_REQUEST:
            return

        target_mac = self.ip_to_mac.get(arp_pkt.dst_ip)
        if target_mac is None:
            self.logger.warning("ARP for unknown IP %s", arp_pkt.dst_ip)
            return

        reply = packet.Packet()
        reply.add_protocol(ethernet.ethernet(
            dst=eth_pkt.src, src=target_mac,
            ethertype=ether_types.ETH_TYPE_ARP))
        reply.add_protocol(arp.arp(
            opcode=arp.ARP_REPLY,
            src_mac=target_mac,  src_ip=arp_pkt.dst_ip,
            dst_mac=arp_pkt.src_mac, dst_ip=arp_pkt.src_ip))
        reply.serialize()

        actions = [parser.OFPActionOutput(in_port)]
        out = parser.OFPPacketOut(
            datapath=datapath, buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER, actions=actions, data=reply.data)
        datapath.send_msg(out)

    # ICMP fast path
    # routes ICMP packets immediately without going through the batch window
    # no flow rule is installed, each ICMP packet is handled individually
    # this keeps pingall and connectivity tests working without stale rules

    def _route_icmp(self, msg, datapath, in_port, src_ip, dst_ip):
        ofp    = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid   = datapath.id
        layer, pod, switch = get_switch_info(dpid)

        parts    = dst_ip.split('.')
        dst_pod  = int(parts[1])
        dst_edge = int(parts[2])
        dst_host = int(parts[3])

        out_port = None

        if layer == 2:
            # core switch routes to dst pod, port equals pod number
            out_port = dst_pod

        elif layer == 1:
            if dst_pod == pod:
                # agg routes down to the correct edge switch
                out_port = dst_edge
            else:
                # agg routes up to least loaded core uplink
                load3 = self.polled_load.get(dpid, {}).get(3, 0.0)
                load4 = self.polled_load.get(dpid, {}).get(4, 0.0)
                out_port = 3 if load3 <= load4 else 4

        elif layer == 0:
            if dst_pod == pod and dst_edge == switch:
                # same edge switch, route directly to host port
                out_port = dst_host
            else:
                # edge routes up to least loaded agg uplink
                load3 = self.polled_load.get(dpid, {}).get(3, 0.0)
                load4 = self.polled_load.get(dpid, {}).get(4, 0.0)
                out_port = 3 if load3 <= load4 else 4

        if out_port is None:
            return

        actions = [parser.OFPActionOutput(out_port)]
        data    = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        out     = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    # packet in handler
    # classifies each incoming packet and routes it to the right handler
    # LLDP and IPv6 are dropped immediately
    # ARP goes to the static proxy
    # ICMP goes to the fast path with no batch delay
    # TCP and UDP are checked against the flow cache then enqueued

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg      = ev.msg
        datapath = msg.datapath
        in_port  = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        if eth.ethertype == ether_types.ETH_TYPE_IPV6:
            return
        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            self._handle_arp(datapath, in_port, pkt)
            return
        if eth.ethertype != ether_types.ETH_TYPE_IP:
            return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is None:
            return

        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst
        proto  = ip_pkt.proto

        src_port = dst_port = None
        if proto == 6:
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            if tcp_pkt:
                src_port = tcp_pkt.src_port
                dst_port = tcp_pkt.dst_port
        elif proto == 17:
            udp_pkt = pkt.get_protocol(udp.udp)
            if udp_pkt:
                src_port = udp_pkt.src_port
                dst_port = udp_pkt.dst_port
        elif proto == 1:
            # ICMP bypasses batch entirely
            self._route_icmp(msg, datapath, in_port, src_ip, dst_ip)
            return

        priority = PRIORITY_UDP if proto == 17 else PRIORITY_TCP

        # check flow cache to avoid re batching duplicate packet ins
        # TCP uses full 5 tuple since each connection has unique src port
        # UDP uses (src_ip, dst_ip, proto, dst_port) since iperf UDP
        # always uses dst port 5001 and src port varies per packet
        if proto == 6:
            flow_key = (src_ip, dst_ip, proto, src_port, dst_port)
            if flow_key in self.installed_flows:
                return
        elif proto == 17:
            flow_key = (src_ip, dst_ip, proto, dst_port)
            if flow_key in self.installed_flows:
                return

        flow_entry = {
            'datapath': datapath,
            'in_port':  in_port,
            'msg':      msg,
            'src_ip':   src_ip,
            'dst_ip':   dst_ip,
            'proto':    proto,
            'src_port': src_port,
            'dst_port': dst_port,
            'priority': priority,
        }

        if self.processing:
            self.next_batch.append(flow_entry)
        else:
            self.pending_batch.append(flow_entry)

    # batch window loop
    # fires every BATCH_WINDOW_S seconds and processes all pending flows

    def _batch_window_loop(self):
        while True:
            hub.sleep(BATCH_WINDOW_S)
            self._process_batch()

    def _process_batch(self):
        if not self.pending_batch:
            return

        self.processing    = True
        current_batch      = self.pending_batch
        self.pending_batch = []

        # snapshot polled load as working load for this batch
        # working_load is mutated as flows are assigned so each
        # flow in the batch sees the load updated by prior assignments
        self.working_load = {
            dpid: dict(ports)
            for dpid, ports in self.polled_load.items()
        }

        # sort by priority descending, UDP first then TCP
        current_batch.sort(key=lambda f: f['priority'], reverse=True)

        self.logger.info(
            "[PEDL] Processing batch of %d flows (%d TCP, %d UDP)",
            len(current_batch),
            sum(1 for f in current_batch if f['proto'] == 6),
            sum(1 for f in current_batch if f['proto'] != 6),
        )

        for flow in current_batch:
            self._route_and_install(flow)

        self.pending_batch.extend(self.next_batch)
        self.next_batch  = []
        self.processing  = False

    # core PEDL routing, implements Algorithm 2 from the paper
    #
    # step 1, enumerate all upward candidate paths
    # step 2, compute SD of upward link loads for each candidate
    # step 3, sort candidates by SD ascending, tiebreak on total load
    # step 4, pick the best candidate
    # step 5, install flow rules along the full path
    # step 6, update working_load so the next flow sees committed load
    # step 7, record in flow cache to block duplicate packet ins
    # step 8, send the first packet out immediately

    def _route_and_install(self, flow):
        src_ip = flow['src_ip']
        dst_ip = flow['dst_ip']

        src_parts = src_ip.split('.')
        src_pod   = int(src_parts[1])
        src_edge  = int(src_parts[2])
        src_host  = int(src_parts[3])

        dst_parts = dst_ip.split('.')
        dst_pod   = int(dst_parts[1])
        dst_edge  = int(dst_parts[2])
        dst_host  = int(dst_parts[3])

        # step 1
        candidates = enumerate_upward_paths(src_pod, src_edge,
                                            dst_pod, dst_edge)

        def sd_for(upward_path):
            return compute_upward_sd(upward_path, self.working_load)

        def total_load_for(upward_path):
            return sum(
                self.working_load.get(dpid, {}).get(port, 0.0)
                for dpid, port in upward_path
            )

        # steps 2 and 3
        candidates_with_sd = [(c, sd_for(c)) for c in candidates]
        candidates_with_sd.sort(key=lambda x: (x[1], total_load_for(x[0])))

        best_upward, best_sd = candidates_with_sd[0]

        self.logger.info(
            "[PEDL] flow %s->%s priority=%d upward_ports=%s sd=%.4f total_load=%.2f",
            src_ip, dst_ip, flow['priority'],
            [(hex(d), p) for d, p in best_upward],
            best_sd,
            total_load_for(best_upward),
        )

        # step 4
        full_path = build_full_path(
            src_pod, src_edge, src_host,
            dst_pod, dst_edge, dst_host,
            best_upward
        )

        # step 5
        flow_key = {
            'src_ip':   src_ip,
            'dst_ip':   dst_ip,
            'proto':    flow['proto'],
            'src_port': flow['src_port'],
            'dst_port': flow['dst_port'],
        }
        self._install_path(full_path, flow_key)

        # step 6, update working load by expected utilisation of this flow
        # UDP is 5M on 10Mbps which is 50 percent, TCP uncapped is about 70
        # accurate load accounting makes SD meaningful for the next flow
        # also credit agg switches for same pod flows since they are not
        # included in best_upward but still carry the flow load
        flow_load = WORKING_LOAD_UDP if flow['proto'] == 17 else WORKING_LOAD_TCP

        for dpid, port in best_upward:
            if dpid not in self.working_load:
                self.working_load[dpid] = {}
            self.working_load[dpid][port] = (
                self.working_load[dpid].get(port, 0.0) + flow_load
            )

        # credit agg for same pod flows, agg is not in best_upward but
        # it still carries the traffic so future flows should see its load
        if src_pod == dst_pod and src_edge != dst_edge and best_upward:
            edge_up_port = best_upward[0][1]
            agg_idx      = edge_up_port - HALF
            agg_dpid     = make_dpid_int(1, src_pod, agg_idx)
            if agg_dpid not in self.working_load:
                self.working_load[agg_dpid] = {}
            self.working_load[agg_dpid][dst_edge] = (
                self.working_load[agg_dpid].get(dst_edge, 0.0) + flow_load
            )

        # step 7
        if flow['proto'] == 6:
            cache_key = (src_ip, dst_ip, flow['proto'],
                         flow['src_port'], flow['dst_port'])
            self.installed_flows.add(cache_key)
        elif flow['proto'] == 17:
            cache_key = (src_ip, dst_ip, flow['proto'], flow['dst_port'])
            self.installed_flows.add(cache_key)

        # step 8
        self._send_packet_out(flow, full_path)

    def _send_packet_out(self, flow, full_path):
        # sends the original buffered packet out on the first hop port
        # full_path[0] is always the src edge switch
        msg      = flow['msg']
        datapath = flow['datapath']
        ofp      = datapath.ofproto
        parser   = datapath.ofproto_parser

        if not full_path:
            return

        _, out_port = full_path[0]
        actions     = [parser.OFPActionOutput(out_port)]
        data        = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        out         = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=flow['in_port'],
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    # port stats monitoring
    # polls every switch every MONITOR_INTERVAL seconds
    # computes tx utilisation as percent of link capacity
    # updates polled_load which becomes the baseline for the next batch

    def _monitor_loop(self):
        while True:
            hub.sleep(MONITOR_INTERVAL)
            for dp in list(self.connected_switches.values()):
                self._poll_switch(dp)

    def _poll_switch(self, dp):
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        req    = parser.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY)
        dp.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply(self, ev):
        body = ev.msg.body
        dpid = ev.msg.datapath.id
        prev = self.prev_port_stats.get(dpid, {})

        usage = {}
        for stat in body:
            port_no  = stat.port_no
            rx_bytes = stat.rx_bytes
            tx_bytes = stat.tx_bytes
            prev_rx, prev_tx = prev.get(port_no, (rx_bytes, tx_bytes))

            rx_delta = rx_bytes - prev_rx
            tx_delta = tx_bytes - prev_tx
            rx_pct   = (rx_delta / (LINK_SPEED_BPS * MONITOR_INTERVAL)) * 100
            tx_pct   = (tx_delta / (LINK_SPEED_BPS * MONITOR_INTERVAL)) * 100

            usage[port_no] = {
                'rx': rx_pct, 'tx': tx_pct,
                'rx_delta': rx_delta, 'tx_delta': tx_delta,
            }

        self.prev_port_stats[dpid] = {
            s.port_no: (s.rx_bytes, s.tx_bytes) for s in body
        }

        # update switch_stats snapshot for TH_INTERVAL aggregation
        if dpid in self.switch_stats:
            self.prev_switch_stats[dpid] = self.switch_stats[dpid]
        self.switch_stats[dpid] = {
            s.port_no: (s.rx_bytes, s.tx_bytes)
            for s in body if s.port_no in (1, 2, 3, 4)
        }

        if dpid not in self.polled_load:
            self.polled_load[dpid] = {}
        for port_no, stats in usage.items():
            # skip OVS LOCAL port which is not a real network link
            if port_no > 1000:
                continue
            self.polled_load[dpid][port_no] = stats['tx']

    def _monitor_throughput(self):
        """Aggregate link utilization and write stats every TH_INTERVAL."""
        while True:
            self.th_prev_stats = {dpid: dict(ports) for dpid, ports in self.switch_stats.items()}
            hub.sleep(TH_INTERVAL)
            self._calculate_layer_utilization()
            self._write_final_stats()

    def _calculate_layer_utilization(self):
        """Accumulate per-layer upward-port throughput for final stats."""
        layer_ports = {0: {}, 1: {}}

        self.logger.info("[TH] === Starting throughput calculation ===")
        self.logger.info("[TH] switch_stats keys: %s", list(self.switch_stats.keys()))
        self.logger.info("[TH] prev_switch_stats keys: %s", list(self.th_prev_stats.keys()))

        for dpid, curr_ports in self.switch_stats.items():
            layer, pod, switch = get_switch_info(dpid)
            if layer not in (0, 1):
                continue
            prev_ports = self.th_prev_stats.get(dpid, {})
            layer_name = {0: "edge", 1: "agg"}.get(layer, "unknown")

            self.logger.info("[TH] dpid=0x%x (%s pod=%d switch=%d) curr_ports=%s prev_ports=%s",
                           dpid, layer_name, pod, switch, list(curr_ports.keys()), list(prev_ports.keys()))

            if not prev_ports:
                self.logger.info("[TH] dpid=0x%x: skipping (no previous stats)", dpid)
                continue

            for port in (3, 4):
                if port not in curr_ports or port not in prev_ports:
                    self.logger.debug("[TH] dpid=0x%x port %d: missing (curr=%s prev=%s)",
                                    dpid, port, port in curr_ports, port in prev_ports)
                    continue
                _, curr_tx = curr_ports[port]
                _, prev_tx = prev_ports[port]
                tx_delta = curr_tx - prev_tx

                self.logger.info("[TH] dpid=0x%x port %d: curr_tx=%d prev_tx=%d delta=%d",
                               dpid, port, curr_tx, prev_tx, tx_delta)

                if port not in layer_ports[layer]:
                    layer_ports[layer][port] = []
                layer_ports[layer][port].append(tx_delta)

        # accumulate throughput per layer and port for final stats
        for layer in (0, 1):
            interval_vals = []
            for port in (3, 4):
                if port in layer_ports[layer]:
                    port_txs = layer_ports[layer][port]
                    self.logger.info("[TH] layer=%d port=%d txs=%s", layer, port, port_txs)
                    if port_txs:
                        interval_vals.extend(port_txs)
                        avg_th = sum(port_txs) / len(port_txs)
                        self.layer_throughputs[layer][port].append(avg_th)
                        layer_name = ["edge->agg", "agg->core"][layer]
                        self.logger.info(
                            "[TH] %s port %d: avg_throughput=%.2f bytes/sec (accumulated: %d samples)",
                            layer_name, port, avg_th, len(self.layer_throughputs[layer][port])
                        )
            if interval_vals:
                self.layer_jain_vals[layer].append(interval_vals)

    def _write_final_stats(self):
        """Write final Jain index and throughput stats at end of simulation."""
        os.makedirs(self.log_name, exist_ok=True)
        run_id = os.getenv("RYU_RUN_ID", "run")
        stats_file = f"{self.log_name}/{run_id}_controller_stats.txt"
        self.logger.info(f"Writing final statistics to {stats_file}")

        with open(stats_file, 'w') as f:
            f.write("=" * 60 + "\n")
            f.write("FINAL SIMULATION STATISTICS\n")
            f.write("=" * 60 + "\n\n")

            for layer in (0, 1):
                layer_name = ["edge->agg", "agg->core"][layer]
                f.write(f"\n{layer_name.upper()} LAYER:\n")
                f.write("-" * 60 + "\n")

                port3_throughputs = self.layer_throughputs[layer][3]
                port4_throughputs = self.layer_throughputs[layer][4]

                # Per-port throughput and utilization
                for port, throughputs in [(3, port3_throughputs), (4, port4_throughputs)]:
                    if throughputs:
                        avg = (sum(throughputs) / len(throughputs)) / TH_INTERVAL
                        utilization = (avg / LINK_SPEED_BPS) * 100
                        f.write(f"    Port {port}:\n")
                        f.write(f"    Samples: {len(throughputs)}\n")
                        f.write(f"    Avg Throughput: {avg:.2f} bytes/sec\n")
                        f.write(f"    Avg Utilization: {utilization:.2f}%\n")

                # Jain index across all switch uplinks per interval
                jain_samples = []
                for vals in self.layer_jain_vals[layer]:
                    n = len(vals)
                    s = sum(vals)
                    sq = sum(v**2 for v in vals)
                    if sq > 0:
                        jain_samples.append((s**2) / (n * sq))
                if jain_samples:
                    jain_idx = sum(jain_samples) / len(jain_samples)
                    f.write(f"  Jain Index (fairness across all switch uplinks): {jain_idx:.6f}\n")
                    f.write(f"  Total Intervals: {len(jain_samples)}\n")

        self.logger.info(f"Final statistics written to {stats_file}")
