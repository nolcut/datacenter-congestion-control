import argparse
import json
from pathlib import Path


def parse_json_stream(text):
    """Parse concatenated JSON objects from iperf3 --json output."""
    decoder = json.JSONDecoder()
    idx = 0
    results = []
    while idx < len(text):
        # skip whitespace
        while idx < len(text) and text[idx] in ' \t\n\r':
            idx += 1
        if idx >= len(text):
            break
        try:
            obj, end_idx = decoder.raw_decode(text, idx)
            results.append(obj)
            idx = end_idx
        except json.JSONDecodeError:
            # skip one char and try again (corrupted boundary)
            idx += 1
    return results


def aggregate_iperf3_stats(log_dir):
    log_path = Path(log_dir)

    if not log_path.exists() or not log_path.is_dir():
        print(f"Error: Directory '{log_dir}' does not exist.")
        return

    print(f"\n{'='*60}")
    print(f"Results for: {log_dir}")
    print(f"{'='*60}")

    json_files = sorted(log_path.glob("h*_port*.json"))
    if not json_files:
        print("No iperf3 JSON log files found.")
        return

    tcp_bytes = 0
    tcp_bps_vals = []
    udp_bytes = 0
    udp_bps_vals = []
    udp_jitter_vals = []
    udp_lost_total = 0
    udp_packets_total = 0
    tcp_host_count = set()
    udp_host_count = set()

    for f in json_files:
        text = f.read_text()
        if not text.strip():
            continue
        for obj in parse_json_stream(text):
            # detect protocol
            try:
                proto = obj["start"]["test_start"]["protocol"]
            except (KeyError, TypeError):
                continue

            if proto == "TCP":
                tcp_host_count.add(f.name)
                try:
                    summary = obj["end"]["sum_received"]
                    tcp_bytes += summary.get("bytes", 0)
                    bps = summary.get("bits_per_second", 0)
                    if 0 <= bps < 1e15:
                        tcp_bps_vals.append(bps)
                except (KeyError, TypeError):
                    pass

            elif proto == "UDP":
                udp_host_count.add(f.name)
                try:
                    summary = obj["end"]["sum"]
                    # jitter/loss live in end.sum on server side
                    udp_jitter_vals.append(summary.get("jitter_ms", 0))
                    udp_lost_total += summary.get("lost_packets", 0)
                    udp_packets_total += summary.get("packets", 0)
                    # bytes/bps are 0 server-side for UDP; derive from packets * blksize
                    blksize = obj.get("start", {}).get("test_start", {}).get("blksize", 1448)
                    packets = summary.get("packets", 0)
                    seconds = summary.get("seconds", 0)
                    est_bytes = packets * blksize
                    udp_bytes += est_bytes
                    if seconds > 0:
                        bps = est_bytes * 8 / seconds
                        if 0 <= bps < 1e15:
                            udp_bps_vals.append(bps)
                except (KeyError, TypeError):
                    pass

    # TCP results
    if tcp_bps_vals:
        avg_tcp_bps = sum(tcp_bps_vals) / len(tcp_bps_vals)
        print(f"=== TCP STATISTICS ({len(tcp_host_count)} log files) ===")
        print(f"Total Bytes Transmitted: {tcp_bytes:,.0f} bytes ({tcp_bytes / (1024**3):.2f} GB)")
        print(f"Average Bandwidth:       {avg_tcp_bps / 1_000_000:.2f} Mbps\n")
    else:
        print("No TCP log files found.\n")

    # UDP results
    if udp_bps_vals:
        avg_udp_bps = sum(udp_bps_vals) / len(udp_bps_vals)
        avg_jitter = sum(udp_jitter_vals) / len(udp_jitter_vals) if udp_jitter_vals else 0
        overall_loss = (udp_lost_total / udp_packets_total * 100) if udp_packets_total > 0 else 0
        print(f"=== UDP STATISTICS ({len(udp_host_count)} log files) ===")
        print(f"Total Bytes Transmitted: {udp_bytes:,.0f} bytes ({udp_bytes / (1024**3):.2f} GB)")
        print(f"Average Bandwidth:       {avg_udp_bps / 1_000_000:.2f} Mbps")
        print(f"Average Jitter:          {avg_jitter:.3f} ms")
        print(f"Total Lost Datagrams:    {udp_lost_total:,.0f}")
        print(f"Total Percent Loss:      {overall_loss:.3f}%")
    else:
        print("No UDP log files found.")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Aggregate iperf3 JSON logs.")
    parser.add_argument(
        "log_dir",
        type=str,
        nargs="?",
        default=".",
        help="Path to the folder containing the JSON files (defaults to current directory)"
    )
    args = parser.parse_args()
    aggregate_iperf3_stats(args.log_dir)

