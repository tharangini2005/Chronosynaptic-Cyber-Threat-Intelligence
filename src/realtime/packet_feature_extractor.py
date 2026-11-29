import sys
import os
import json
import statistics
from collections import defaultdict

from scapy.all import rdpcap, IP, IPv6, TCP, UDP


def get_ips(packet):
    if IP in packet:
        return packet[IP].src, packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst
    return None, None


def get_protocol(packet):
    if TCP in packet:
        return "tcp"
    if UDP in packet:
        return "udp"
    return None


def get_ports(packet):
    if TCP in packet:
        return int(packet[TCP].sport), int(packet[TCP].dport)
    if UDP in packet:
        return int(packet[UDP].sport), int(packet[UDP].dport)
    return None, None


def get_flags(packet):
    result = {
        "fin": 0,
        "syn": 0,
        "rst": 0,
        "psh": 0,
        "ack": 0,
        "urg": 0
    }

    if TCP not in packet:
        return result

    flags = packet[TCP].flags

    result["fin"] = int("F" in flags)
    result["syn"] = int("S" in flags)
    result["rst"] = int("R" in flags)
    result["psh"] = int("P" in flags)
    result["ack"] = int("A" in flags)
    result["urg"] = int("U" in flags)

    return result


def mean(values):
    return float(statistics.mean(values)) if values else 0.0


def std(values):
    return float(statistics.pstdev(values)) if len(values) >= 2 else 0.0


def variance(values):
    return float(statistics.pvariance(values)) if len(values) >= 2 else 0.0


def make_key(src_ip, src_port, dst_ip, dst_port, protocol):
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)

    if a <= b:
        return a, b, protocol

    return b, a, protocol


def create_features(packets):

    packets = sorted(packets, key=lambda x: x["timestamp"])

    if not packets:
        return None

    first = packets[0]

    source_ip = first["src_ip"]
    source_port = first["src_port"]

    destination_ip = first["dst_ip"]
    destination_port = first["dst_port"]

    protocol = first["protocol"]

    source_endpoint = (source_ip, source_port)

    forward = [
        p for p in packets
        if (p["src_ip"], p["src_port"]) == source_endpoint
    ]

    backward = [
        p for p in packets
        if (p["src_ip"], p["src_port"]) != source_endpoint
    ]

    fwd_lengths = [p["length"] for p in forward]
    bwd_lengths = [p["length"] for p in backward]
    all_lengths = [p["length"] for p in packets]

    timestamps = [p["timestamp"] for p in packets]

    duration = max(
        timestamps[-1] - timestamps[0],
        0.0
    )

    fwd_count = len(forward)
    bwd_count = len(backward)

    fwd_bytes = sum(fwd_lengths)
    bwd_bytes = sum(bwd_lengths)

    total_packets = len(packets)
    total_bytes = fwd_bytes + bwd_bytes

    flow_iat = [
        timestamps[i] - timestamps[i - 1]
        for i in range(1, len(timestamps))
    ]

    fwd_times = [p["timestamp"] for p in forward]

    bwd_times = [p["timestamp"] for p in backward]

    fwd_iat = [
        fwd_times[i] - fwd_times[i - 1]
        for i in range(1, len(fwd_times))
    ]

    bwd_iat = [
        bwd_times[i] - bwd_times[i - 1]
        for i in range(1, len(bwd_times))
    ]

    flag_counts = {
        "fin": 0,
        "rst": 0,
        "psh": 0,
        "ack": 0,
        "urg": 0
    }

    fwd_psh = 0
    fwd_urg = 0

    for packet in packets:
        for name in flag_counts:
            flag_counts[name] += packet["flags"][name]

    for packet in forward:
        fwd_psh += packet["flags"]["psh"]
        fwd_urg += packet["flags"]["urg"]

    if duration > 0:
        bytes_per_second = total_bytes / duration
        packets_per_second = total_packets / duration
        fwd_per_second = fwd_count / duration
        bwd_per_second = bwd_count / duration
    else:
        bytes_per_second = 0.0
        packets_per_second = 0.0
        fwd_per_second = 0.0
        bwd_per_second = 0.0

    down_up_ratio = (
        bwd_count / fwd_count
        if fwd_count > 0
        else 0.0
    )

    init_win_forward = None
    init_win_backward = None

    for packet in forward:
        if packet["tcp_window"] is not None:
            init_win_forward = packet["tcp_window"]
            break

    for packet in backward:
        if packet["tcp_window"] is not None:
            init_win_backward = packet["tcp_window"]
            break

    fwd_payloads = [
        p["payload_length"]
        for p in forward
        if p["payload_length"] > 0
    ]

    active = [x for x in flow_iat if x <= 1.0]
    idle = [x for x in flow_iat if x > 1.0]

    return {
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "protocol": protocol,

        "flow_duration": duration,

        "total_fwd_packets": fwd_count,
        "total_backward_packets": bwd_count,

        "total_length_fwd_packets": fwd_bytes,
        "total_length_bwd_packets": bwd_bytes,

        "fwd_packet_length_max": max(fwd_lengths) if fwd_lengths else 0,
        "fwd_packet_length_min": min(fwd_lengths) if fwd_lengths else 0,
        "fwd_packet_length_mean": mean(fwd_lengths),
        "fwd_packet_length_std": std(fwd_lengths),

        "bwd_packet_length_max": max(bwd_lengths) if bwd_lengths else 0,
        "bwd_packet_length_min": min(bwd_lengths) if bwd_lengths else 0,
        "bwd_packet_length_mean": mean(bwd_lengths),
        "bwd_packet_length_std": std(bwd_lengths),

        "flow_bytes_per_second": bytes_per_second,
        "flow_packets_per_second": packets_per_second,

        "flow_iat_mean": mean(flow_iat),
        "flow_iat_std": std(flow_iat),
        "flow_iat_max": max(flow_iat) if flow_iat else 0.0,
        "flow_iat_min": min(flow_iat) if flow_iat else 0.0,

        "fwd_iat_total": sum(fwd_iat),
        "fwd_iat_mean": mean(fwd_iat),
        "fwd_iat_std": std(fwd_iat),
        "fwd_iat_max": max(fwd_iat) if fwd_iat else 0.0,
        "fwd_iat_min": min(fwd_iat) if fwd_iat else 0.0,

        "bwd_iat_total": sum(bwd_iat),
        "bwd_iat_mean": mean(bwd_iat),
        "bwd_iat_std": std(bwd_iat),
        "bwd_iat_max": max(bwd_iat) if bwd_iat else 0.0,
        "bwd_iat_min": min(bwd_iat) if bwd_iat else 0.0,

        "fwd_psh_flags": fwd_psh,
        "fwd_urg_flags": fwd_urg,

        "fwd_header_length": 0,
        "bwd_header_length": 0,

        "fwd_packets_per_second": fwd_per_second,
        "bwd_packets_per_second": bwd_per_second,

        "min_packet_length": min(all_lengths) if all_lengths else 0,
        "max_packet_length": max(all_lengths) if all_lengths else 0,

        "packet_length_mean": mean(all_lengths),
        "packet_length_std": std(all_lengths),
        "packet_length_variance": variance(all_lengths),

        "fin_flag_count": flag_counts["fin"],
        "rst_flag_count": flag_counts["rst"],
        "psh_flag_count": flag_counts["psh"],
        "ack_flag_count": flag_counts["ack"],
        "urg_flag_count": flag_counts["urg"],

        "down_up_ratio": down_up_ratio,

        "average_packet_size": mean(all_lengths),

        "avg_bwd_segment_size": mean(bwd_lengths),

        "subflow_bwd_bytes": bwd_bytes,

        "init_win_bytes_forward": init_win_forward,
        "init_win_bytes_backward": init_win_backward,

        "act_data_pkt_fwd": len(fwd_payloads),

        "min_seg_size_forward": min(fwd_payloads) if fwd_payloads else 0,

        "active_mean": mean(active),
        "active_std": std(active),
        "active_max": max(active) if active else 0.0,
        "active_min": min(active) if active else 0.0,

        "idle_mean": mean(idle),
        "idle_std": std(idle),
        "idle_max": max(idle) if idle else 0.0,
        "idle_min": min(idle) if idle else 0.0,

        "packet_count": total_packets,

        "total_bytes": total_bytes,
        "source_bytes": fwd_bytes,
        "destination_bytes": bwd_bytes
    }


def main():

    print("=" * 70)
    print("       BIDIRECTIONAL PACKET FEATURE EXTRACTOR")
    print("=" * 70)

    if len(sys.argv) < 2:
        print()
        print("Usage:")
        print(
            "python3 src/realtime/packet_feature_extractor.py "
            "<input.pcapng> <output.json>"
        )
        sys.exit(1)

    pcap_file = os.path.abspath(sys.argv[1])

    if len(sys.argv) >= 3:
        output_file = os.path.abspath(sys.argv[2])
    else:
        output_file = os.path.join(
            os.path.dirname(pcap_file),
            "packet_features.json"
        )

    print()
    print("Reading PCAP:")
    print(pcap_file)

    if not os.path.exists(pcap_file):
        print()
        print("ERROR: PCAP file not found.")
        sys.exit(1)

    packets = rdpcap(pcap_file)

    print()
    print("Packets loaded:", len(packets))

    flows = defaultdict(list)
    skipped = 0

    for packet in packets:

        src_ip, dst_ip = get_ips(packet)

        if src_ip is None:
            skipped += 1
            continue

        protocol = get_protocol(packet)

        if protocol is None:
            skipped += 1
            continue

        src_port, dst_port = get_ports(packet)

        if src_port is None:
            skipped += 1
            continue

        if TCP in packet:
            payload_length = len(
                bytes(packet[TCP].payload)
            )
            tcp_window = int(packet[TCP].window)

        elif UDP in packet:
            payload_length = len(
                bytes(packet[UDP].payload)
            )
            tcp_window = None

        else:
            payload_length = 0
            tcp_window = None

        record = {
            "timestamp": float(packet.time),

            "src_ip": src_ip,
            "dst_ip": dst_ip,

            "src_port": src_port,
            "dst_port": dst_port,

            "protocol": protocol,

            "length": len(packet),

            "payload_length": payload_length,

            "tcp_window": tcp_window,

            "flags": get_flags(packet)
        }

        key = make_key(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol
        )

        flows[key].append(record)

    print()
    print("Bidirectional flows detected:", len(flows))
    print("Packets skipped:", skipped)

    records = []

    for flow in flows.values():

        result = create_features(flow)

        if result is not None:
            records.append(result)

    print()
    print("Feature records created:")
    print(len(records))

    os.makedirs(
        os.path.dirname(output_file),
        exist_ok=True
    )

    with open(
        output_file,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            records,
            file,
            indent=4
        )

    print()
    print("Saved to:")
    print(output_file)

    if records:
        print()
        print("First bidirectional flow:")
        print(
            json.dumps(
                records[0],
                indent=4
            )
        )

    print()
    print("=" * 70)
    print("PACKET FEATURE EXTRACTION COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()
