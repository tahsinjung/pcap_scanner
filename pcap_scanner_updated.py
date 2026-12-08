import argparse
import csv
import html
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


# ---------------------------------------------------------------------------
# Design tokens (fixed categorical order + status colors; identical in both
# light/dark since the dashboard page selects the viewer's OS theme via CSS).
# ---------------------------------------------------------------------------
PROTOCOL_ORDER = ["TCP", "UDP", "ICMP", "Other IP", "Non-IP"]
PROTOCOL_COLOR = {
    "TCP": "#257de0",       # categorical slot 1 - blue
    "UDP": "#f47230",       # categorical slot 2 - orange
    "ICMP": "#00b894",      # categorical slot 3 - aqua
    "Other IP": "#f2a600",  # categorical slot 4 - yellow
    "Non-IP": "#ee7fac",    # categorical slot 5 - magenta
}
SERIES_BLUE = "#257de0"
STATUS_CRITICAL = "#dc3c3d"
STATUS_GOOD = "#0aac23"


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


def write_csv(output_path, window_counts, window_info, window_seconds, step_seconds, threshold, anomalies, baseline_indices):
    csv_path = output_path / "window_results.csv"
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
    return csv_path


# ---------------------------------------------------------------------------
# SVG chart builders (static, no JS - hand-rolled per the house chart spec:
# 2px round-cap lines, hairline solid gridlines, 8px status dots with a 2px
# surface ring, fixed categorical color order, direct end labels).
# ---------------------------------------------------------------------------

def _nice_ticks(max_value, count=4):
    if max_value <= 0:
        return [0]
    raw_step = max_value / count
    magnitude = 10 ** (len(str(int(raw_step))) - 1) if raw_step >= 1 else 1
    for base in (1, 2, 5, 10):
        step = base * magnitude
        if step * count >= max_value:
            break
    ticks = [int(step * i) for i in range(count + 1)]
    return ticks


def build_line_chart_svg(window_counts, step_seconds, baseline_indices, threshold, anomalies):
    width, height = 920, 320
    margin_l, margin_r, margin_t, margin_b = 56, 24, 20, 32
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    n = len(window_counts)
    max_count = max(window_counts) if window_counts else 1
    ticks = _nice_ticks(max_count, 4)
    y_max = max(ticks[-1], max_count, 1)

    def x_at(i):
        if n <= 1:
            return margin_l
        return margin_l + (i / (n - 1)) * plot_w

    def y_at(count):
        return margin_t + plot_h - (count / y_max) * plot_h

    anomaly_set = {i for i, _ in anomalies}
    baseline_set = set(baseline_indices)

    parts = []
    parts.append(f'<svg viewBox="0 0 {width} {height}" class="viz-chart" role="img" '
                  f'aria-label="Packet count per sliding window, with anomalous windows marked">')

    # gridlines + y ticks
    for t in ticks:
        y = y_at(t)
        parts.append(f'<line x1="{margin_l}" y1="{y:.1f}" x2="{width - margin_r}" y2="{y:.1f}" '
                      f'class="viz-grid"/>')
        parts.append(f'<text x="{margin_l - 10}" y="{y + 4:.1f}" class="viz-tick" text-anchor="end">{t:,}</text>')

    # baseline axis
    parts.append(f'<line x1="{margin_l}" y1="{margin_t + plot_h}" x2="{width - margin_r}" '
                  f'y2="{margin_t + plot_h}" class="viz-axis"/>')

    # threshold reference line
    if threshold <= y_max * 1.4:
        ty = y_at(threshold)
        parts.append(f'<line x1="{margin_l}" y1="{ty:.1f}" x2="{width - margin_r}" y2="{ty:.1f}" '
                      f'class="viz-threshold"/>')
        parts.append(f'<text x="{width - margin_r}" y="{ty - 6:.1f}" class="viz-threshold-label" '
                      f'text-anchor="end">Threshold ({threshold:.1f}/window)</text>')

    # area fill (10% wash) + line
    if n > 0:
        points = [(x_at(i), y_at(c)) for i, c in enumerate(window_counts)]
        line_path = "M " + " L ".join(f"{x:.1f} {y:.1f}" for x, y in points)
        area_path = (line_path + f" L {points[-1][0]:.1f} {margin_t + plot_h:.1f}"
                     f" L {points[0][0]:.1f} {margin_t + plot_h:.1f} Z")
        parts.append(f'<path d="{area_path}" class="viz-area"/>')
        parts.append(f'<path d="{line_path}" class="viz-line" fill="none"/>')

        # anomaly markers
        for i, count in anomalies:
            x, y = x_at(i), y_at(count)
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" class="viz-anomaly-dot"/>')

        # end label (last value)
        last_x, last_y = points[-1]
        parts.append(f'<text x="{last_x - 6:.1f}" y="{last_y - 10:.1f}" class="viz-endlabel" '
                      f'text-anchor="end">{window_counts[-1]:,}</text>')

    # x axis labels (start / mid / end, in seconds)
    if n > 0:
        end_seconds = (n - 1) * step_seconds
        for frac, label_s in ((0.0, 0), (0.5, end_seconds / 2), (1.0, end_seconds)):
            x = margin_l + frac * plot_w
            anchor = "start" if frac == 0 else ("end" if frac == 1 else "middle")
            parts.append(f'<text x="{x:.1f}" y="{height - 8}" class="viz-tick" text-anchor="{anchor}">'
                          f'{label_s:.0f}s</text>')

    parts.append('</svg>')
    return "\n".join(parts)


def build_protocol_bar_svg(protocols):
    ordered = [(name, protocols.get(name, 0)) for name in PROTOCOL_ORDER if protocols.get(name, 0) > 0]
    for name, count in protocols.items():
        if name not in PROTOCOL_ORDER:
            ordered.append((name, count))
    ordered.sort(key=lambda item: item[1], reverse=True)

    width = 920
    row_h = 34
    bar_max_w = 620
    margin_l = 120
    height = max(1, len(ordered)) * row_h + 16

    max_count = max((c for _, c in ordered), default=1)
    parts = [f'<svg viewBox="0 0 {width} {height}" class="viz-chart" role="img" '
             f'aria-label="Packet count by protocol">']

    for row, (name, count) in enumerate(ordered):
        y = row * row_h + 8
        bar_w = (count / max_count) * bar_max_w if max_count else 0
        color = PROTOCOL_COLOR.get(name, "#9c9c9c")
        parts.append(f'<text x="{margin_l - 12}" y="{y + 16}" class="viz-category-label" '
                      f'text-anchor="end">{html.escape(name)}</text>')
        parts.append(f'<rect x="{margin_l}" y="{y}" width="{bar_w:.1f}" height="20" rx="4" '
                      f'fill="{color}"/>')
        parts.append(f'<text x="{margin_l + bar_w + 8:.1f}" y="{y + 16}" class="viz-endlabel-dark">'
                      f'{count:,}</text>')

    parts.append('</svg>')
    return "\n".join(parts)


def build_dashboard_html(window_counts, window_info, protocols, packet_total, window_seconds,
                          step_seconds, threshold, anomalies, baseline_indices, baseline_method,
                          baseline_upper_limit, pcap_name, generated_at):
    anomaly_count = len(anomalies)
    stat_tone = "critical" if anomaly_count > 0 else "good"

    line_svg = build_line_chart_svg(window_counts, step_seconds, baseline_indices, threshold, anomalies)
    bar_svg = build_protocol_bar_svg(protocols)

    protocol_rows = "".join(
        f'<tr><td><span class="viz-swatch" style="background:{PROTOCOL_COLOR.get(name, "#9c9c9c")}"></span>'
        f'{html.escape(name)}</td><td class="num">{count:,}</td></tr>'
        for name, count in protocols.most_common()
    )

    if anomalies:
        anomaly_rows = []
        for index, count in anomalies:
            info = window_info[index]
            start_s = index * step_seconds
            end_s = start_s + window_seconds
            pkt_range = f'{info["start_packet"]:,}–{info["end_packet"]:,}' if info["start_packet"] is not None else "—"
            ts_range = (f'{format_timestamp(info["first_timestamp"])} – {format_timestamp(info["last_timestamp"])}'
                        if info["first_timestamp"] is not None else "—")
            anomaly_rows.append(
                f'<tr><td class="num">{index}</td><td>{start_s:.2f}s–{end_s:.2f}s</td>'
                f'<td class="num">{count:,}</td><td>{pkt_range}</td><td>{ts_range}</td></tr>'
            )
        anomaly_table = "".join(anomaly_rows)
    else:
        anomaly_table = '<tr><td colspan="5" class="viz-empty">No anomalous windows were flagged.</td></tr>'

    baseline_note = (
        f'Automatic — {len(baseline_indices)} candidate windows at or below '
        f'{baseline_upper_limit:.2f} packets/window'
        if baseline_method == "automatic"
        else f'Manual — {len(baseline_indices)} windows selected by the operator'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PCAP Anomaly Dashboard</title>
<style>
  :root {{
    color-scheme: light;
    --surface-1: #ffffff;
    --page-plane: #f9f9f9;
    --text-primary: #191919;
    --text-secondary: #666666;
    --grid: #e7e7e7;
    --axis: #c2c2c2;
    --border: rgba(11,11,11,0.10);
    --status-critical: {STATUS_CRITICAL};
    --status-good: {STATUS_GOOD};
    --series-blue: {SERIES_BLUE};
  }}
  @media (prefers-color-scheme: dark) {{
    :root:where(:not([data-theme="light"])) {{
      color-scheme: dark;
      --surface-1: #191919;
      --page-plane: #0b0b0b;
      --text-primary: #efefef;
      --text-secondary: #9c9c9c;
      --grid: #303030;
      --axis: #474747;
      --border: rgba(255,255,255,0.10);
      --series-blue: #338ced;
    }}
  }}
  :root[data-theme="dark"] {{
    color-scheme: dark;
    --surface-1: #191919;
    --page-plane: #0b0b0b;
    --text-primary: #efefef;
    --text-secondary: #9c9c9c;
    --grid: #303030;
    --axis: #474747;
    --border: rgba(255,255,255,0.10);
    --series-blue: #338ced;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{ margin: 0; background: var(--page-plane); color: var(--text-primary);
                font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }}
  .viz-root {{ max-width: 980px; margin: 0 auto; padding: 24px 16px 48px; }}
  header.viz-header {{ margin-bottom: 20px; }}
  header.viz-header h1 {{ font-size: 22px; font-weight: 600; margin: 0 0 4px; }}
  header.viz-header p {{ margin: 0; color: var(--text-secondary); font-size: 13px; }}
  .viz-card {{ background: var(--surface-1); border: 1px solid var(--border); border-radius: 10px;
               padding: 18px 20px; margin-bottom: 18px; }}
  .viz-card h2 {{ font-size: 15px; font-weight: 600; margin: 0 0 14px; }}
  .viz-stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 14px; }}
  .viz-stat {{ background: var(--surface-1); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .viz-stat .label {{ font-size: 12px; color: var(--text-secondary); margin-bottom: 6px; }}
  .viz-stat .value {{ font-size: 28px; font-weight: 600; font-variant-numeric: proportional-nums; }}
  .viz-stat.tone-critical .value {{ color: var(--status-critical); }}
  .viz-stat.tone-good .value {{ color: var(--status-good); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--text-secondary); font-weight: 500; font-size: 12px; }}
  td.num, th.num {{ font-variant-numeric: tabular-nums; text-align: right; }}
  .viz-swatch {{ display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 8px; }}
  .viz-empty {{ color: var(--text-secondary); text-align: center; padding: 16px; }}
  .viz-grid {{ stroke: var(--grid); stroke-width: 1; }}
  .viz-axis {{ stroke: var(--axis); stroke-width: 1; }}
  .viz-tick {{ fill: var(--text-secondary); font-size: 11px; }}
  .viz-category-label {{ fill: var(--text-primary); font-size: 12px; }}
  .viz-endlabel {{ fill: var(--text-primary); font-size: 12px; font-weight: 600; }}
  .viz-endlabel-dark {{ fill: var(--text-primary); font-size: 12px; font-variant-numeric: tabular-nums; }}
  .viz-line {{ stroke: var(--series-blue); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }}
  .viz-area {{ fill: var(--series-blue); opacity: 0.10; stroke: none; }}
  .viz-threshold {{ stroke: var(--status-critical); stroke-width: 1; stroke-dasharray: 4 3; }}
  .viz-threshold-label {{ fill: var(--status-critical); font-size: 11px; }}
  .viz-anomaly-dot {{ fill: var(--status-critical); stroke: var(--surface-1); stroke-width: 2; }}
  .viz-chart {{ width: 100%; height: auto; display: block; }}
  .viz-note {{ color: var(--text-secondary); font-size: 12px; margin-top: 10px; }}
  footer.viz-footer {{ color: var(--text-secondary); font-size: 12px; margin-top: 24px; }}
</style>
</head>
<body>
<div class="viz-root">
  <header class="viz-header">
    <h1>PCAP Network Anomaly Dashboard</h1>
    <p>Source capture: {html.escape(pcap_name)} &middot; Generated {generated_at}</p>
  </header>

  <div class="viz-stat-grid viz-card">
    <div class="viz-stat">
      <div class="label">Packets analyzed</div>
      <div class="value">{packet_total:,}</div>
    </div>
    <div class="viz-stat">
      <div class="label">Windows analyzed</div>
      <div class="value">{len(window_counts):,}</div>
    </div>
    <div class="viz-stat tone-{stat_tone}">
      <div class="label">Anomalous windows</div>
      <div class="value">{anomaly_count:,}</div>
    </div>
    <div class="viz-stat">
      <div class="label">High-traffic threshold</div>
      <div class="value">{threshold:.1f}</div>
    </div>
  </div>

  <div class="viz-card">
    <h2>Packet volume per window ({window_seconds:g}s window, {step_seconds:g}s step)</h2>
    {line_svg}
    <p class="viz-note">Blue line &amp; wash: packet count per sliding window. Dashed red line: anomaly
    threshold ({threshold:.2f} packets/window). Red dots: windows flagged as anomalous. Baseline method: {baseline_note}.</p>
  </div>

  <div class="viz-card">
    <h2>Packets by protocol</h2>
    {bar_svg}
    <table style="margin-top:14px">
      <thead><tr><th>Protocol</th><th class="num">Packets</th></tr></thead>
      <tbody>{protocol_rows}</tbody>
    </table>
  </div>

  <div class="viz-card">
    <h2>Flagged windows</h2>
    <table>
      <thead><tr><th class="num">Window</th><th>Time range</th><th class="num">Packets</th>
      <th>Packet range</th><th>Observed UTC range</th></tr></thead>
      <tbody>{anomaly_table}</tbody>
    </table>
  </div>

  <footer class="viz-footer">
    Unusual packet volume is not proof of malicious activity &mdash; investigate flagged windows in a
    packet analyzer before drawing conclusions.
  </footer>
</div>
</body>
</html>
"""


def write_dashboard(output_path, window_counts, window_info, protocols, packet_total, window_seconds,
                     step_seconds, threshold, anomalies, baseline_indices, baseline_method,
                     baseline_upper_limit, pcap_path):
    output_path.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    dashboard_html = build_dashboard_html(
        window_counts, window_info, protocols, packet_total, window_seconds, step_seconds,
        threshold, anomalies, baseline_indices, baseline_method, baseline_upper_limit,
        pcap_path.name, generated_at,
    )
    dashboard_path = output_path / "dashboard.html"
    dashboard_path.write_text(dashboard_html, encoding="utf-8")

    csv_path = write_csv(output_path, window_counts, window_info, window_seconds, step_seconds,
                          threshold, anomalies, baseline_indices)
    return dashboard_path, csv_path


def main():
    start = time.perf_counter()
    parser = argparse.ArgumentParser(description="Detect unusually high packet volumes in a PCAP using sliding windows, and render a dashboard.")
    parser.add_argument("pcap", help="Input .pcap or .pcapng file")
    parser.add_argument("--window", type=float, default=10, help="Window length in seconds (default: 10)")
    parser.add_argument("--step", type=float, default=2, help="Time between window starts in seconds (default: 2)")
    parser.add_argument("--baseline-method", choices=["automatic", "manual"], default="automatic", help="Baseline selection method (default: automatic)")
    parser.add_argument("--baseline", type=int, default=5, help="Minimum candidate windows required for automatic selection (default: 5)")
    parser.add_argument("--baseline-start", type=int, help="First window of manual baseline (inclusive)")
    parser.add_argument("--baseline-end", type=int, help="Last window of manual baseline (inclusive)")
    parser.add_argument("--sigma", type=float, default=2.0, help="Threshold multiplier (default: 2.0)")
    parser.add_argument("--output", default="pcap_dashboard", help="Output folder (default: pcap_dashboard)")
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
        dashboard_path, csv_path = write_dashboard(
            Path(args.output), counts, window_info, protocols, packet_total, args.window, args.step,
            threshold, anomalies, baseline_indices, args.baseline_method, baseline_upper_limit, pcap_path,
        )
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
    print(f"Dashboard saved to: {dashboard_path.resolve()}")
    print(f"Raw window data saved to: {csv_path.resolve()}")

if __name__ == "__main__":
    main()
