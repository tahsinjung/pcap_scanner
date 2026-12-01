import argparse
import csv
import statistics
import sys
import subprocess
import time
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

#in case Scapy is not installed yet
try:
    from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP
except ModuleNotFoundError:
    print("Scapy is not installed. Installing now...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "scapy"])
    from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP


def format_timestamp(timestamp):
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat(timespec="milliseconds")


def read_packets(pcap_path):
    packets = []
    protocols = Counter()
    first_timestamp = None
    packet_total = 0

    with PcapReader(str(pcap_path)) as capture:
        for packet_number, packet in enumerate(capture, start=1):
            packet_total += 1
            timestamp = float(packet.time)
            if first_timestamp is None:
                first_timestamp = timestamp

            relative_time = timestamp - first_timestamp
            packets.append((relative_time, packet_number))

            if TCP in packet:
                protocols["TCP"] += 1
            elif UDP in packet:
                protocols["UDP"] += 1
            elif ICMP in packet:
                protocols["ICMP"] += 1
            elif IP in packet or IPv6 in packet:
                protocols["Other IP"] += 1
            else:
                protocols["Non-IP"] += 1

    if packet_total == 0:
        raise ValueError("The PCAP file contains no packets.")

    packets.sort(key=lambda item: item[0])
    packet_times = [item[0] for item in packets]
    packet_numbers = [item[1] for item in packets]
    last_relative_time = packet_times[-1]
    return (packet_times, packet_numbers, protocols, packet_total, first_timestamp, last_relative_time)

def build_sliding_windows(packet_times, packet_numbers, window_seconds, step_seconds, first_timestamp, last_relative_time):
    window_counts = []
    window_info = []
    start = 0.0

    while start <= last_relative_time:
        end = start + window_seconds
        left = bisect_left(packet_times, start)
        right = bisect_left(packet_times, end)
        count = right - left
        window_counts.append(count)

        if count > 0:
            numbers = packet_numbers[left:right]
            first_packet = min(numbers)
            last_packet = max(numbers)

            first_observed_time = packet_times[left]
            last_observed_time = packet_times[right - 1]

            window_info.append({
                "start_packet": first_packet,
                "end_packet": last_packet,
                "first_timestamp": first_timestamp + first_observed_time,
                "last_timestamp": first_timestamp + last_observed_time,
            })
        else:
            window_info.append({
                "start_packet": None,
                "end_packet": None,
                "first_timestamp": None,
                "last_timestamp": None,
            })
        start += step_seconds
    return window_counts, window_info

def select_automatic_baseline(window_counts, minimum_baseline):
    mean_count = statistics.mean(window_counts)
    stddev = (statistics.stdev(window_counts) if len(window_counts) > 1 else 0.0)
    upper_limit = mean_count + 2 * stddev
    baseline_indices = [index for index, count in enumerate(window_counts) if count <= upper_limit]

    if len(baseline_indices) < minimum_baseline:
        raise ValueError(
            f"Automatic selection found only "
            f"{len(baseline_indices)} candidate baseline windows. "
            f"At least {minimum_baseline} are required. "
            "Try a longer capture or use manual selection."
        )
    return baseline_indices, upper_limit

def select_manual_baseline(window_counts, start, end):
    if start < 0 or end < start:
        raise ValueError(
            "Manual baseline start must be non-negative and "
            "end must be greater than or equal to start."
        )

    if end >= len(window_counts):
        raise ValueError(
            f"Baseline end window {end} is outside the capture. "
            f"The last available window is {len(window_counts) - 1}."
        )

    baseline_indices = list(range(start, end + 1))

    if len(baseline_indices) < 2:
        raise ValueError("Manual baseline must contain at least two windows.")
    return baseline_indices

def find_anomalies(window_counts, baseline_indices, sigma):
    baseline = [window_counts[index] for index in baseline_indices] 
    mean_count = statistics.mean(baseline)
    stddev = (statistics.stdev(baseline) if len(baseline) > 1 else 0.0)

    threshold = mean_count + sigma * stddev
    baseline_set = set(baseline_indices)
    anomalies = []

    for index, count in enumerate(window_counts):
        if index not in baseline_set and count > threshold:
            anomalies.append((index, count))

    return threshold, anomalies

def write_report(output_path, window_counts, window_info, protocols, packet_total, window_seconds, step_seconds, threshold, anomalies, baseline_indices, baseline_method, baseline_upper_limit=None):
    output_path.mkdir(parents=True, exist_ok=True)
    csv_path = output_path / "window_results.csv"
    summary_path = output_path / "summary.txt"
    anomaly_windows = {index for index, _ in anomalies}
    baseline_set = set(baseline_indices)

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["window", "start_seconds", "end_seconds", "start_packet", "end_packet", "first_packet_timestamp_utc", "last_packet_timestamp_utc", "packet_count", "baseline", "threshold", "anomaly"])

        for index, count in enumerate(window_counts):
            start_seconds = index * step_seconds
            end_seconds = start_seconds + window_seconds
            info = window_info[index]

            first_timestamp = info["first_timestamp"]
            last_timestamp = info["last_timestamp"]

            writer.writerow([
                index,
                round(start_seconds, 3),
                round(end_seconds, 3),
                info["start_packet"] if info["start_packet"] is not None else "",
                info["end_packet"] if info["end_packet"] is not None else "",
                format_timestamp(first_timestamp) if first_timestamp is not None else "",
                format_timestamp(last_timestamp) if last_timestamp is not None else "",
                count,
                "YES" if index in baseline_set else "NO",
                round(threshold, 2),
                "YES" if index in anomaly_windows else "NO",
            ])

    with summary_path.open("w", encoding="utf-8") as file:
        file.write("PCAP Network Anomaly Report\n")
        file.write("===========================\n")
        file.write(f"Packets analyzed: {packet_total}\n")
        file.write(f"Window length: {window_seconds:g} seconds\n")
        file.write(f"Window step: {step_seconds:g} seconds\n")
        file.write(f"Windows analyzed: {len(window_counts)}\n")
        file.write(f"Baseline method: {baseline_method}\n")
        file.write(f"Baseline windows selected: {len(baseline_indices)}\n")

        if baseline_method == "automatic":
            file.write(f"Baseline candidate upper limit: {baseline_upper_limit:.2f} packets/window\n")
        file.write(f"High-traffic detection threshold: {threshold:.2f} packets/window\n")
        file.write(f"Anomalous windows: {len(anomalies)}\n\n")

        file.write("Protocol totals:\n")
        for protocol, count in protocols.most_common():
            file.write(f"  {protocol}: {count}\n")

        file.write("\nFlagged windows:\n")
        if anomalies:
            for index, count in anomalies:
                info = window_info[index]
                start_seconds = index * step_seconds
                end_seconds = start_seconds + window_seconds

                file.write(
                    f"  Window {index}: {count} packets "
                    f"({start_seconds:.2f}s–{end_seconds:.2f}s)\n"
                )

                if info["start_packet"] is not None:
                    file.write(
                        f"    Packet range: "
                        f"{info['start_packet']}–{info['end_packet']}\n"
                    )
                    file.write(
                        f"    Observed UTC range: "
                        f"{format_timestamp(info['first_timestamp'])} – "
                        f"{format_timestamp(info['last_timestamp'])}\n"
                    )
        else:
            file.write("  None\n")

        file.write(
            "\nNote: Unusual packet volume is not proof of malicious activity. "
            "Investigate flagged windows in a packet analyzer.\n"
        )


def main():
    start = time.perf_counter()
    parser = argparse.ArgumentParser(description="Detect unusually high packet volumes in a PCAP using sliding windows.")
    parser.add_argument("pcap", help="Input .pcap or .pcapng file")
    parser.add_argument("--window", type=float, default=10, help="Window length in seconds (default: 10)")
    parser.add_argument("--step", type=float, default=2, help="Time between window starts in seconds (default: 2)")
    parser.add_argument("--baseline-method", choices=["automatic", "manual"], default="automatic", help="Baseline selection method (default: automatic)")
    parser.add_argument("--baseline", type=int, default=5, help="Minimum candidate windows required for automatic selection (default: 5)")
    parser.add_argument("--baseline-start", type=int, help="First window of manual baseline (inclusive)")
    parser.add_argument("--baseline-end", type=int, help="Last window of manual baseline (inclusive)")
    parser.add_argument("--sigma", type=float, default=2.0, help="Threshold multiplier (default: 2.0)")
    parser.add_argument("--output", default="pcap_results", help="Output folder (default: pcap_results)")
    args = parser.parse_args()

    if args.window <= 0:
        parser.error("--window must be greater than zero")
    if args.step <= 0:
        parser.error("--step must be greater than zero")
    if args.baseline < 2:
        parser.error("--baseline must be at least 2")
    if args.sigma < 0:
        parser.error("--sigma cannot be negative")
    if args.step > args.window:
        parser.error("--step cannot be greater than --window")

    if args.baseline_method == "manual":
        if (args.baseline_start is None or args.baseline_end is None):
            parser.error("Manual method requires --baseline-start and --baseline-end.")

    elif (args.baseline_start is not None or args.baseline_end is not None):
        parser.error("--baseline-start and --baseline-end can only be used with --baseline-method manual.")

    pcap_path = Path(args.pcap)
    if not pcap_path.is_file():
        parser.error(f"PCAP file not found: {pcap_path}")

    try:
        packet_times, packet_numbers, protocols, packet_total, first_timestamp, last_relative_time = read_packets(pcap_path)
        counts, window_info = build_sliding_windows(packet_times, packet_numbers, args.window, args.step, first_timestamp, last_relative_time)

        baseline_upper_limit = None
        if args.baseline_method == "automatic":
            baseline_indices, baseline_upper_limit = (select_automatic_baseline(counts, args.baseline))
        else:
            baseline_indices = select_manual_baseline(counts, args.baseline_start, args.baseline_end)

        threshold, anomalies = find_anomalies(counts, baseline_indices, args.sigma)
        write_report(Path(args.output), counts, window_info, protocols, packet_total, args.window, args.step, threshold, anomalies, baseline_indices, args.baseline_method, baseline_upper_limit)
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))

    elapsed = time.perf_counter() - start
    print(f"Program finished in {elapsed:.2f}s")
    print(f"Analyzed {packet_total} packets across {len(counts)} windows.")
    print(f"Window length: {args.window:g} seconds")
    print(f"Window step: {args.step:g} seconds")
    print(f"Baseline calculation method: {args.baseline_method}")
    print(f"High-traffic threshold: {threshold:.2f} packets/window")
    print(f"Flagged {len(anomalies)} anomalous window(s).")
    print(f"Reports saved to: {Path(args.output).resolve()}")

if __name__ == "__main__":
    main()