from final_ft import FatTree

from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.log import setLogLevel
from mininet.clean import cleanup

import psutil
import argparse
import os
import time
import random
import threading

# iperf3 port pool: ports 5201-5215 per destination host
BASE_PORT = 5201
N_PORTS = 15
port_in_use = {}  # host_ip -> set of ports currently in use
port_lock = threading.Lock()


def acquire_port(host_ip):
    with port_lock:
        used = port_in_use.setdefault(host_ip, set())
        for port in range(BASE_PORT, BASE_PORT + N_PORTS):
            if port not in used:
                used.add(port)
                return port
    return None


def release_port(host_ip, port):
    with port_lock:
        used = port_in_use.get(host_ip)
        if used:
            used.discard(port)


def wait_and_release(proc, host_ip, port):
    """Daemon thread target: wait for iperf3 to exit, then free the port."""
    proc.wait()
    release_port(host_ip, port)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--id', default='run', help='Name of the output log folder')
    parser.add_argument('--mode', default='random',
                        choices=['random', 'poisson', 'bursty', 'elephant', 'heavytail'],
                        help='Traffic pattern to generate')
    parser.add_argument('--seed', type=int, default=42,
                        help='Random seed for reproducible traffic (default: 42)')
    args = parser.parse_args()

    random.seed(args.seed)
    os.makedirs(args.id, exist_ok=True)

    # create k=4 fat tree
    topo = FatTree(k=4)
    net = Mininet(
        topo=topo,
        link=TCLink,
        controller=lambda name: RemoteController(name, ip='127.0.0.1', port=6633),
    )

    net.start()

    print("Sleeping while mininet starts")
    time.sleep(3)

    hosts = net.hosts
    servers = []

    # start iperf3 listeners on each host
    for idx, h in enumerate(hosts, start=1):
        servers.append(h.popen("python3 server_listen-3.py %d %s" % (idx, args.id)))

    print("Waiting while servers start")
    time.sleep(10)

    # start cpu monitor
    cpu_stop = threading.Event()
    cpu_thread = threading.Thread(
        target=cpu_monitor, args=(cpu_stop,), daemon=True
    )
    cpu_thread.start()

    generate_heavytail_traffic(hosts)

    for s in servers:
        s.terminate()

    cpu_stop.set()
    cpu_thread.join(timeout=3)

    net.stop()
    cleanup()


def _launch_iperf3(client, server, proto, duration=None, size=None, bw=None):
    """Launch an iperf3 client flow with port allocation. Returns (proc, port) or (None, None)."""
    port = acquire_port(server.IP())
    if port is None:
        print(f"[WARN] No free port on {server.IP()}, skipping flow")
        return None, None

    cmd = f'iperf3 -c {server.IP()} -p {port}'
    if proto == "UDP":
        bw_str = bw or '5M'
        cmd += f' -u -b {bw_str}'
    if duration is not None:
        cmd += f' -t {duration}'
    if size is not None:
        cmd += f' -n {size}'

    print(f"[flow] {proto} {client.IP()} -> {server.IP()}:{port}"
          + (f" t={duration}s" if duration else "")
          + (f" n={size}" if size else ""))

    proc = client.popen(cmd)
    threading.Thread(target=wait_and_release, args=(proc, server.IP(), port), daemon=True).start()
    return proc, port


def generate_heavytail_traffic(hosts, duration=180, lam=0.5):
    stop = threading.Event()
    seeds = [random.randrange(2**32) for _ in hosts]
    procs = []
    procs_lock = threading.Lock()

    def host_thread(src, seed):
        rng = random.Random(seed)
        others = [h for h in hosts if h != src]
        while not stop.is_set():
            time.sleep(rng.expovariate(lam))
            if stop.is_set():
                break
            dst = rng.choice(others)
            size = min(int(rng.paretovariate(1.2) * 150_000), 10_000_000)
            proto = "UDP" if rng.random() < 0.3 else "TCP"
            proc, _ = _launch_iperf3(src, dst, proto, size=str(size))
            if proc:
                with procs_lock:
                    procs.append(proc)

    threads = [threading.Thread(target=host_thread, args=(h, s), daemon=True)
               for h, s in zip(hosts, seeds)]
    for t in threads:
        t.start()
        time.sleep(0.5)

    time.sleep(duration)
    stop.set()

    for t in threads:
        t.join(timeout=5)

    with procs_lock:
        for p in procs:
            p.terminate()


def generate_poisson_traffic(hosts, duration=60, lam=0.3):
    stop = threading.Event()
    seeds = [random.randrange(2**32) for _ in hosts]

    def host_thread(src, seed):
        rng = random.Random(seed)
        others = [h for h in hosts if h != src]
        while not stop.is_set():
            time.sleep(rng.expovariate(lam))
            if stop.is_set():
                break
            dst = rng.choice(others)
            size = int(rng.expovariate(1.0 / 100_000))
            proto = "UDP" if rng.random() < 0.3 else "TCP"
            _launch_iperf3(src, dst, proto, size=str(size))

    threads = [threading.Thread(target=host_thread, args=(h, s), daemon=True)
               for h, s in zip(hosts, seeds)]
    for t in threads:
        t.start()
    time.sleep(duration)
    stop.set()
    for t in threads:
        t.join(timeout=5)


def cpu_monitor(stop_event, threshold=90, interval=0.1):
    while not stop_event.is_set():
        per_cpu = psutil.cpu_percent(interval=interval, percpu=True)
        peak = max(per_cpu)
        if peak >= threshold:
            print(f"[WARN] CPU core at {peak:.1f}% (avg {sum(per_cpu)/len(per_cpu):.1f}%) - results may be unreliable")


if __name__ == '__main__':
    main()

