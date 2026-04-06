"""
Authors: Nolan Cutler, Owen Wickman

ECMP controller for n-ary fattree Mininet topology using layer 3 routing
with Predictive ECMP (P-ECMP) using fading polynomial filter for congestion prediction

Port convention:
    edge:         ports 1,2 -> down (hosts), ports 3,4 -> up (agg)
    aggregater:   ports 1,2 -> down (edge) -> ports 3,4 -> up (core)
    core:         port N -> pod N (agg)

Host IP convention: 10.pod.edge.host
Mac convention: 00:00:01:layer:pod:switch (switches), 10:00:00:pod:edge:host (hosts)
"""

import atexit
import os
import signal
import sys

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER
from ryu.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import ether_types
from ryu.lib.packet import ipv4
from ryu.lib.packet import tcp
from ryu.lib.packet import udp
from ryu.lib.packet import arp
from ryu.lib import hub
class PECMPController(app_manager.RyuApp):
    """
    ECMP Controller for fat tree
    """

    # links will all be same speed for fat tree
    # 10 Mbps = 10,000,000 bits/sec = 1,250,000 bytes/sec
    LINK_SPEED_BPS = (10 * 1000 * 1000) / 8  # 10 Mbps in bytes/sec
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # Measure link utilization ever 6 seconds
    TH_INTERVAL = 6 

    # P-ECMP fading polynomial filter parameters (degree 3, θ=0.99)
    PECMP_THETA = 0.99
    PECMP_ALPHA = 1.0 - (PECMP_THETA ** 4)
    PECMP_GAMMA = ((1.0 - PECMP_THETA)**3) * (1 + PECMP_THETA)
    PECMP_BETA = (1 / 6.0) * ((1.0 - PECMP_THETA)**2) * (11 + (14*PECMP_THETA) + (11 * (PECMP_THETA**2)))
    PECMP_DELTA = (1 / 6.0) * ((1 - PECMP_THETA) ** 4)

    def __init__(self, *args, **kwargs):
        super(PECMPController, self).__init__(*args, **kwargs)

        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

        self.ip_to_mac = build_ip_to_mac(4)
        self.connected_switches = {}  # { dpid: datapth object }

        # for monitoring switches
        self.th_prev_stats = {}
        self.monitor = hub.spawn(self._monitor_switches)
        self.interval = 2  # seconds between polls
        self.switch_stats = {}       # { dpid: { port_no: (rx_bytes, tx_bytes) } }
        self.prev_switch_stats = {}  # previous snapshot of switch_stats
        self.pecmp_prev_state = {}   # { dpid: { port: (dp3, dp2, dp1, dp0) } }

        # pecmp_predicted[dpid][port_no] = de-biased predicted drop bytes
        self.pecmp_predicted = {}

        # fairness and throughput - accumulate over entire simulation
        self.layer_jain_vals = {0: [], 1: []}
        self.layer_throughputs = {0: {3: [], 4: []}, 1: {3: [], 4: []}}
        self.log_name = os.getenv("LOG_NAME", "run")

        # Spawn thread to aggregate metrics every TH_INTERVAL
        self.th_monitor = hub.spawn(self._monitor_throughput)

        # Register exit handler to write final stats
        atexit.register(self._write_final_stats)

        self.logger.debug("[DEBUG] ip_to_mac table (k=4):")
        for ip, mac in sorted(self.ip_to_mac.items()):
            parts = ip.split(".")
            self.logger.debug(
                f"[DEBUG] {ip} -> {mac}  (pod={parts[1]}, edge={parts[2]}, host={parts[3]})"
            )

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
                        avg = (sum(throughputs) / len(throughputs)) / self.TH_INTERVAL
                        utilization = (avg / self.LINK_SPEED_BPS) * 100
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

    def _monitor_throughput(self):
        """Aggregate link utilization and write stats every TH_INTERVAL"""
        while True:
            self.th_prev_stats = {dpid: dict(ports) for dpid, ports in self.switch_stats.items()}
            hub.sleep(self.TH_INTERVAL)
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

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        dpid = datapath.id
        layer, pod, switch = get_switch_info(dpid)

        self.connected_switches[dpid] = datapath
        self.logger.info("Switch connected: dpid=0x%x (decimal=%d)", dpid, dpid)
        self.logger.info(
            "  -> Decoded: layer=%d (%s), pod=%d, switch=%d",
            layer,
            {0: "edge", 1: "agg", 2: "core"}.get(layer, "unknown"),
            pod,
            switch,
        )
        self.logger.info(
            "  -> Total connected: %d/20 switches", len(self.connected_switches)
        )

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)
        ]
        self.add_flow(datapath, 0, 0, match, actions)

        # downward rules
        if layer == 2:  # core
            for pod_num in range(1, 5):
                out_port = pod_num        # port N → pod N
                match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_dst=f"10.{pod_num}.0.0/16"  # matches all hosts in pod
                )
                actions = [parser.OFPActionOutput(out_port)]
                self.add_flow(datapath, 0, 10, match, actions)
            return

        if layer == 1:  # aggregation
            for edge in range(1, 3):
                out_port = edge
                match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_dst=f"10.{pod}.{edge}.0/24"
                )
                actions = [parser.OFPActionOutput(out_port)]
                self.add_flow(datapath, 0, 10, match, actions)
            return

        if layer == 0:  # edge
            for host in range(1, 3):
                out_port = host
                match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_dst=f"10.{pod}.{switch}.{host}"  # exact host match
                )
                actions = [parser.OFPActionOutput(out_port)]
                self.add_flow(datapath, 0, 10, match, actions)
            return

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def switch_dead_handler(self, ev):
        datapath = ev.datapath
        dpid = datapath.id
        if dpid is None:
            return

        self.connected_switches.pop(dpid, None)
        self.pecmp_prev_state.pop(dpid, None)
        self.switch_stats.pop(dpid, None)
        self.prev_switch_stats.pop(dpid, None)

        self.logger.warning(
            "Switch DISCONNECTED: dpid=0x%x, remaining: %d/20",
            dpid,
            len(self.connected_switches),
        )

    def add_flow(
        self, datapath, hard_timeout, priority, match, actions, buffer_id=None
    ):
        # def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id is not None:
            mod = parser.OFPFlowMod(
                datapath=datapath,
                buffer_id=buffer_id,
                priority=priority,
                hard_timeout=hard_timeout,
                match=match,
                instructions=inst,
            )
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=priority,
                hard_timeout=hard_timeout,
                match=match,
                instructions=inst,
            )
        datapath.send_msg(mod)

    def _select_upward_port(self, dpid, flow_hash):
        """Pick port 3 or 4 using P-ECMP predictions"""
        predicted = self.pecmp_predicted.get(dpid, {})
        p3 = predicted.get(3, None)
        p4 = predicted.get(4, None)

        if p3 is None or p4 is None:
            p3 = p4= 0

        w3 = 1.0 / (1.0 + p3)
        w4 = 1.0 / (1.0 + p4)

        # select port 3 with probability w3/(w3+w4), port 4 otherwise
        threshold = w3 / (w3 + w4)
        return 3 if (abs(flow_hash) % 1000) < (threshold * 1000) else 4

    def _handle_arp(self, datapath, in_port, pkt):
        """
        Handle ARP requests by proxying from pre-populated ip_to_mac table.
        Avoids flooding the network for host discovery.
        """
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        arp_pkt = pkt.get_protocol(arp.arp)
        eth_pkt = pkt.get_protocols(ethernet.ethernet)[0]

        if arp_pkt.opcode != arp.ARP_REQUEST:
            self.logger.info("ARP not a request, ignoring")
            return

        # look up the target MAC in pre-populated table
        target_mac = self.ip_to_mac.get(arp_pkt.dst_ip)
        self.logger.debug(
            "[DEBUG] ARP lookup: ip=%s -> mac=%s", arp_pkt.dst_ip, target_mac
        )
        # DEBUG: show expected breakdown
        parts = arp_pkt.dst_ip.split(".")
        if len(parts) == 4:
            self.logger.debug(
                "[DEBUG] ARP IP decoded: 10.pod=%s.edge=%s.host=%s",
                parts[1],
                parts[2],
                parts[3],
            )
        if target_mac is None:
            self.logger.warning(
                "ARP request for unknown IP %s (not in ip_to_mac table)", arp_pkt.dst_ip
            )
            self.logger.warning(
                "  -> Expected IPs are 10.{1-%d}.{1-%d}.{1-%d}", 4, 2, 2
            )
            return

        self.logger.debug(
            "[DEBUG] ARP opcode=%s src_ip=%s dst_ip=%s",
            arp_pkt.opcode,
            arp_pkt.src_ip,
            arp_pkt.dst_ip,
        )

        # build and send ARP reply directly back to requester
        reply = packet.Packet()
        reply.add_protocol(
            ethernet.ethernet(
                dst=eth_pkt.src, src=target_mac, ethertype=ether_types.ETH_TYPE_ARP
            )
        )
        reply.add_protocol(
            arp.arp(
                opcode=arp.ARP_REPLY,
                src_mac=target_mac,
                src_ip=arp_pkt.dst_ip,
                dst_mac=arp_pkt.src_mac,
                dst_ip=arp_pkt.src_ip,
            )
        )
        reply.serialize()

        self.logger.info(
            f"dpid {datapath.id} sending ARP sending reply to in_port=%s", in_port
        )

        actions = [parser.OFPActionOutput(in_port)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=reply.data,
        )

        datapath.send_msg(out)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            self._handle_arp(datapath, in_port, pkt)
            return

        if eth.ethertype != ether_types.ETH_TYPE_IP:
            return

        dpid = datapath.id
        layer, pod, switch = get_switch_info(dpid)

        # Core switches have static downward rules at priority 10; should never reach here
        if layer == 2:
            self.logger.warning("[WARN] Unexpected IP packet at core dpid=0x%x", dpid)
            return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is None:
            return

        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst
        proto  = ip_pkt.proto

        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        src_port = dst_port = None
        if tcp_pkt is not None:
            src_port, dst_port = tcp_pkt.src_port, tcp_pkt.dst_port
        elif udp_pkt is not None:
            src_port, dst_port = udp_pkt.src_port, udp_pkt.dst_port

        flow_hash = hash((src_ip, dst_ip, proto, src_port, dst_port))
        out_port  = self._select_upward_port(dpid, flow_hash)

        self.logger.info(
            "[P-ECMP] dpid=0x%x %s->%s proto=%d: installing permanent rule -> port %d",
            dpid, src_ip, dst_ip, proto, out_port
        )

        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        if proto == 6 and src_port is not None:   # TCP
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=src_ip, ipv4_dst=dst_ip,
                ip_proto=proto, tcp_src=src_port, tcp_dst=dst_port,
            )
        elif proto == 17 and src_port is not None:  # UDP
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=src_ip, ipv4_dst=dst_ip,
                ip_proto=proto, udp_src=src_port, udp_dst=dst_port,
            )
        else:
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=src_ip, ipv4_dst=dst_ip, ip_proto=proto,
            )

        actions = [parser.OFPActionOutput(out_port)]

        # install permanent rule (hard_timeout=0) at priority 5
        if msg.buffer_id != ofproto.OFP_NO_BUFFER:
            # For TCP (longer idle)
            if proto == 6:
                self.add_flow(datapath, hard_timeout=0, idle_timeout=60, priority=5, match=match, actions=actions)

            # For UDP (shorter idle)
            elif proto == 17:
                self.add_flow(datapath, hard_timeout=0, idle_timeout=15, priority=5, match=match, actions=actions)
        else:
            self.add_flow(datapath, 0, 5, match, actions)
            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=ofproto.OFP_NO_BUFFER,
                in_port=in_port,
                actions=actions,
                data=msg.data,
            )
            datapath.send_msg(out)

    def _monitor_switches(self):
        while True:
            hub.sleep(self.interval)
            for sw in self.connected_switches.values():
                self._poll_switch(sw)

    def _poll_switch(self, datapath):
        self.logger.debug("polling switch %016x", datapath.id)

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req)

    def _get_next_hop(self, dpid, out_port):
        """
        Given a switch dpid and an upward out_port (3 or 4), return
        (next_dpid, next_in_port) for the switch on the other end of that link.

        Topology wiring (k=4, half=2):
          edge  port (half + a_idx)   ->  agg  receives on port e_idx
          agg   port (half + lnk_idx) ->  core receives on port pod
        """
        layer, pod, switch = get_switch_info(dpid)
        half = 2  # k = 4

        if layer == 0:  # edge -> agg
            a_idx = out_port - half          # port 3 -> agg 1, port 4 -> agg 2
            next_dpid = (1 << 16) | (pod << 8) | a_idx
            next_in_port = switch            # agg receives on port = edge index
            return next_dpid, next_in_port

        if layer == 1:  # agg -> core
            lnk_idx = out_port - half        # port 3 -> lnk 1, port 4 -> lnk 2
            core_id = (switch - 1) * half + lnk_idx
            next_dpid = (2 << 16) | (0 << 8) | core_id
            next_in_port = pod               # core receives on port = pod index
            return next_dpid, next_in_port

        return None, None

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        body = ev.msg.body
        dpid = ev.msg.datapath.id
        layer, pod, switch = get_switch_info(dpid)

        self.logger.debug(
            "Getting port stats for switch dpid=0x%x (decimal=%d):", dpid, dpid
        )

        # Save previous snapshot before overwriting
        if dpid in self.switch_stats:
            self.prev_switch_stats[dpid] = self.switch_stats[dpid]

        # Store per-port cumulative (rx, tx) bytes
        curr_ports = {}
        for stat in body:
            if stat.port_no in (1, 2, 3, 4):
                curr_ports[stat.port_no] = (stat.rx_bytes, stat.tx_bytes)
        self.switch_stats[dpid] = curr_ports

        # Only edge/agg route upward
        if layer not in (0, 1):
            return

        prev_ports = self.prev_switch_stats.get(dpid, {})
        if not prev_ports:
            return  # first poll, no previous data yet

        if dpid not in self.pecmp_prev_state:
            self.pecmp_prev_state[dpid] = {}
        if dpid not in self.pecmp_predicted:
            self.pecmp_predicted[dpid] = {}

        for up_port in (3, 4):
            if up_port not in curr_ports or up_port not in prev_ports:
                continue

            # tx delta on our upward port
            tx_delta = curr_ports[up_port][1] - prev_ports[up_port][1]

            # rx delta on the next switch's corresponding inbound port
            next_dpid, next_in_port = self._get_next_hop(dpid, up_port)
            if next_dpid is None:
                continue
            next_curr = self.switch_stats.get(next_dpid, {})
            next_prev = self.prev_switch_stats.get(next_dpid, {})
            if next_in_port not in next_curr or next_in_port not in next_prev:
                continue

            rx_delta = next_curr[next_in_port][0] - next_prev[next_in_port][0]
            dropped_delta = max(0, tx_delta - rx_delta)

            # P-ECMP fading polynomial filter (degree 3)
            dp3, dp2, dp1, dp0 = self.pecmp_prev_state[dpid].get(up_port, (0.0, 0.0, 0.0, 0.0))

            e   = dropped_delta - dp0
            dp3 = dp3 + self.PECMP_DELTA * e
            dp2 = dp2 + 3 * dp3 + self.PECMP_GAMMA * e
            dp1 = dp1 + 2 * dp2 - 3 * dp3 + self.PECMP_BETA * e
            dp0 = dp0 + dp1 - dp2 + dp3 + self.PECMP_ALPHA * e

            self.pecmp_prev_state[dpid][up_port] = (dp3, dp2, dp1, dp0)
            self.pecmp_predicted[dpid][up_port] = dp0

            self.logger.info(
                "[P-ECMP] dpid=0x%x port=%d: tx_delta=%d rx_delta=%d dropped=%d predicted=%.2f",
                dpid, up_port, tx_delta, rx_delta, dropped_delta, dp0
            )


def get_switch_info(dpid):
    layer = (dpid >> 16) & 0xFF
    pod = (dpid >> 8) & 0xFF
    switch = (dpid) & 0xFF
    return (layer, pod, switch)


def build_ip_to_mac(k):
    half = k // 2
    table = {}
    for pod in range(1, k + 1):
        for edge in range(1, half + 1):
            for host in range(1, half + 1):
                ip = f"10.{pod}.{edge}.{host}"
                mac = f"00:00:01:{pod:02x}:{edge:02x}:{host:02x}"
                table[ip] = mac
    return table
