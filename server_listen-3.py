import os
import signal
import subprocess
import sys
import time

N_PORTS = 15
BASE_PORT = 5201

processes = []
log_files = []

def handle_sigterm(signum, frame):
    print("Shutting down iperf3 servers", flush=True)
    for p in processes:
        p.terminate()
    for p in processes:
        p.wait()
    for f in log_files:
        if f and not f.closed:
            f.flush()
            f.close()
    sys.exit(0)

signal.signal(signal.SIGTERM, handle_sigterm)


def main():
    global processes, log_files

    host_idx = sys.argv[1] if len(sys.argv) > 1 else "unknown"
    log_dir  = sys.argv[2] if len(sys.argv) > 2 else "."

    for i in range(N_PORTS):
        port = BASE_PORT + i
        log_path = os.path.join(log_dir, f"h{host_idx}_port{port}.json")
        f = open(log_path, 'a')
        log_files.append(f)

        p = subprocess.Popen(
            ['stdbuf', '-o0', 'iperf3', '-s', '-p', str(port), '--json'],
            stdout=f,
            stderr=subprocess.DEVNULL,
        )
        processes.append(p)

    try:
        while True:
            time.sleep(1)
    finally:
        handle_sigterm(None, None)


if __name__ == '__main__':
    main()

