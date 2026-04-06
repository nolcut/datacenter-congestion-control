"""
Authors: Nolan Cutler, Owen Wickman
This repo contains a mininet implementation of a fat-tree datacenter network
"""
from mininet.topo import Topo
from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel

# link characteristics
LINK_LOSS = 0  # percentage
LINK_DELAY = '1ms'
# link bandwidth (mbps)
CORE_BW = 10
AGG_BW = 10
EDGE_BW = 10

def make_dpid(layer, pod, switch):
    # layer: 0=edge, 1=aggr, 2=core
    # pod: pod index (1 to k), 0 for core
    # switch: offset within pod (1 to k/2)
    return f"{(layer << 16) | (pod << 8) | switch:016x}"

def make_switch_mac(layer, pod, switch):
    # same as make_dpid: layer | pod | switch
    # e.g. edge switch 1 in pod 2 -> 00:00:00:02:01 (layer=0, pod=2, switch=1)
    return f"00:00:00:{layer:02x}:{pod:02x}:{switch:02x}"

class FatTree(Topo):
    """
    k-sized fat-tree with bandwidth 10Mbps links

    Port convention:
        edge:         ports 1,2 -> down (hosts), ports 3,4 -> up (agg)
        aggregate:    ports 1,2 -> down (edge) -> ports 3,4 = up (core)
        core:         port N -> pod N (agg)

    Host IP convention: 10.pod.edge.host

    Switch name convention: e{pod}_{idx} (edge), a{pod}_{idx} (aggregate), c{idx} (core)
    """
    def __init__(self, k=4):
        if (k % 2) != 0 or k < 2:
            raise ValueError("k must be an even integer greater than 2")
        Topo.__init__(self)
        half = k // 2

        # Add (k/2)^2 core switches
        core_switches = {}
        for c_id in range(1, half ** 2 + 1):
            dpid = make_dpid(2, 0, c_id)
            mac = make_switch_mac(2, 0, c_id)
            c_sw = self.addSwitch(f"c{c_id}", dpid=dpid, mac=mac, protocols='OpenFlow13')
            core_switches[c_id] = c_sw

        for pod in range(1, k + 1):
            agg_switches = {}
            edge_switches = {}

            # Add k/2 agg switches per pod
            for i in range(1, half + 1):
                dpid = make_dpid(1, pod, i)
                mac = make_switch_mac(1, pod, i)
                a_sw = self.addSwitch(f"a{pod}_{i}", dpid=dpid, mac=mac, protocols='OpenFlow13')
                agg_switches[i] = a_sw

            # Add k/2 edge switches per pod
            for i in range(1, half + 1):
                dpid = make_dpid(0, pod, i)
                mac = make_switch_mac(0, pod, i)
                e_sw = self.addSwitch(f"e{pod}_{i}", dpid=dpid, mac=mac, protocols='OpenFlow13')
                edge_switches[i] = e_sw

            # Connect hosts to edge switches
            for e_idx, e_sw in edge_switches.items():
                for h_idx in range(1, half + 1):
                    ip  = f"10.{pod}.{e_idx}.{h_idx}"
                    mac = f"00:00:01:{pod:02x}:{e_idx:02x}:{h_idx:02x}"
                    host = self.addHost(f"h{pod}_{e_idx}_{h_idx}", ip=ip, mac=mac)
                    self.addLink(
                        host, e_sw,
                        port1=0, port2=h_idx, # ports 1, 2 on edge = hosts
                        bw=EDGE_BW, delay=LINK_DELAY, loss=LINK_LOSS,
                        use_htb=True, # for accurate traffic characteristics\
                        max_queue_size=50,
                    )

            # Connect edge switches to agg switches
            for e_idx, e_sw in edge_switches.items():
                for a_idx, a_sw in agg_switches.items():
                    self.addLink(
                        e_sw, a_sw,
                        port1=half + a_idx,  # ports 3, 4 on edge
                        port2=e_idx,         # ports 1, 2 on agg
                        bw=AGG_BW, delay=LINK_DELAY, loss=LINK_LOSS,
                        use_htb=True, # for accurate traffic characteristics
                        max_queue_size=50,
                    )

            # Connect agg switches to core switches
            for a_idx, a_sw in agg_switches.items():
                for lnk_idx in range(1, half + 1):
                    core_sw = core_switches[(a_idx - 1) * half + lnk_idx]
                    self.addLink(
                        a_sw, core_sw,
                        port1=half + lnk_idx,  # ports 3, 4 on agg
                        port2=pod,             # port = pod index on core
                        bw=CORE_BW, delay=LINK_DELAY, loss=LINK_LOSS,
                        use_htb=True, # for accurate traffic characteristics
                        max_queue_size=50,
                    )

topos = {'fattree': (lambda: FatTree(k=4))}


if __name__ == '__main__':
    import time

    setLogLevel('info')

    topo = FatTree(k=4)
    net = Mininet(
        topo=topo,
        link=TCLink,
        controller=lambda name: RemoteController(name, ip='127.0.0.1', port=6633)
    )

    time.sleep(2)

    net.start()
    CLI(net)
    net.stop()

