import json
from pathlib import Path
from collections import defaultdict

from scapy.all import rdpcap, IP, IPv6, TCP, UDP


PROJECT_ROOT = Path(__file__).resolve().parents[2]


import sys

if len(sys.argv) < 2:
    print("Usage:")
    print("python3 src/realtime/advanced_flow_features.py <input.pcapng> [output.json]")
    sys.exit(1)

PCAP_FILE = Path(sys.argv[1]).resolve()

if len(sys.argv) >= 3:
    OUTPUT_FILE = Path(sys.argv[2]).resolve()
else:
    OUTPUT_FILE = PCAP_FILE.parent / "advanced_flow_features.json"

IDLE_THRESHOLD = 1.0


def get_ip(packet):

    if IP in packet:
        return packet[IP]

    if IPv6 in packet:
        return packet[IPv6]

    return None


def get_protocol(packet):

    if TCP in packet:
        return "tcp"

    if UDP in packet:
        return "udp"

    return None


def get_ports(packet):

    if TCP in packet:
        return packet[TCP].sport, packet[TCP].dport

    if UDP in packet:
        return packet[UDP].sport, packet[UDP].dport

    return None, None


def make_flow_key(
    source_ip,
    source_port,
    destination_ip,
    destination_port,
    protocol
):

    endpoint_a = (
        str(source_ip),
        int(source_port)
    )

    endpoint_b = (
        str(destination_ip),
        int(destination_port)
    )

    if endpoint_a <= endpoint_b:

        return (
            endpoint_a,
            endpoint_b,
            protocol
        )

    return (
        endpoint_b,
        endpoint_a,
        protocol
    )


def calculate_periods(timestamps):

    timestamps = sorted(timestamps)

    if len(timestamps) < 2:
        return [], []

    active_periods = []
    idle_periods = []

    active_start = timestamps[0]

    for index in range(1, len(timestamps)):

        gap = (
            timestamps[index]
            - timestamps[index - 1]
        )

        if gap > IDLE_THRESHOLD:

            active_period = (
                timestamps[index - 1]
                - active_start
            )

            active_periods.append(
                active_period
            )

            idle_periods.append(
                gap
            )

            active_start = timestamps[index]

    final_active = (
        timestamps[-1]
        - active_start
    )

    active_periods.append(final_active)

    return active_periods, idle_periods


def statistics(values):

    if not values:

        return {
            "mean": 0.0,
            "std": 0.0,
            "max": 0.0,
            "min": 0.0
        }

    average = sum(values) / len(values)

    if len(values) > 1:

        variance = sum(
            (value - average) ** 2
            for value in values
        ) / len(values)

        std = variance ** 0.5

    else:

        std = 0.0

    return {
        "mean": average,
        "std": std,
        "max": max(values),
        "min": min(values)
    }


def main():

    print("=" * 70)
    print("       ADVANCED FLOW FEATURE EXTRACTION")
    print("=" * 70)

    print("\nReading PCAP:")
    print(PCAP_FILE)

    if not PCAP_FILE.exists():

        print("\nERROR: PCAP file not found.")
        return

    packets = rdpcap(str(PCAP_FILE))

    print(
        f"\nPackets loaded: {len(packets)}"
    )

    flows = defaultdict(list)

    for packet in packets:

        ip = get_ip(packet)

        if ip is None:
            continue

        protocol = get_protocol(packet)

        if protocol is None:
            continue

        source_port, destination_port = get_ports(packet)

        if (
            source_port is None
            or destination_port is None
        ):
            continue

        key = make_flow_key(
            ip.src,
            source_port,
            ip.dst,
            destination_port,
            protocol
        )

        flows[key].append(packet)

    print(
        f"Bidirectional flows: {len(flows)}"
    )

    results = []

    for key, flow_packets in flows.items():

        endpoint_a = key[0]
        endpoint_b = key[1]
        protocol = key[2]

        # ----------------------------------------------------
        # Use canonical endpoint A as the forward direction.
        # This makes the flow identity stable for merging.
        # ----------------------------------------------------

        forward_ip = endpoint_a[0]
        forward_port = endpoint_a[1]

        backward_ip = endpoint_b[0]
        backward_port = endpoint_b[1]

        timestamps = sorted(
            float(packet.time)
            for packet in flow_packets
        )

        active_periods, idle_periods = (
            calculate_periods(timestamps)
        )

        active_stats = statistics(
            active_periods
        )

        idle_stats = statistics(
            idle_periods
        )

        # ----------------------------------------------------
        # Count forward TCP data packets
        # ----------------------------------------------------

        forward_data_packets = 0
        min_segment_size = None

        for packet in flow_packets:

            ip = get_ip(packet)

            if ip is None:
                continue

            source_port, destination_port = get_ports(packet)

            if source_port is None:
                continue

            is_forward = (
                str(ip.src) == forward_ip
                and int(source_port) == int(forward_port)
            )

            if not is_forward:
                continue

            if TCP in packet:

                payload_size = len(
                    bytes(packet[TCP].payload)
                )

                if payload_size > 0:

                    forward_data_packets += 1

                tcp_segment_size = len(
                    bytes(packet[TCP])
                )

                if min_segment_size is None:

                    min_segment_size = (
                        tcp_segment_size
                    )

                else:

                    min_segment_size = min(
                        min_segment_size,
                        tcp_segment_size
                    )

        if min_segment_size is None:

            min_segment_size = 0

        # ----------------------------------------------------
        # Create result
        # ----------------------------------------------------

        result = {

            "source_ip":
                forward_ip,

            "source_port":
                forward_port,

            "destination_ip":
                backward_ip,

            "destination_port":
                backward_port,

            "protocol":
                protocol,

            "active_mean":
                active_stats["mean"],

            "active_std":
                active_stats["std"],

            "active_max":
                active_stats["max"],

            "active_min":
                active_stats["min"],

            "idle_mean":
                idle_stats["mean"],

            "idle_std":
                idle_stats["std"],

            "idle_max":
                idle_stats["max"],

            "idle_min":
                idle_stats["min"],

            "act_data_pkt_fwd":
                forward_data_packets,

            "min_seg_size_forward":
                min_segment_size
        }

        results.append(result)

    # --------------------------------------------------------
    # Save results
    # --------------------------------------------------------

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            results,
            file,
            indent=4
        )

    print(
        f"\nAdvanced records created: {len(results)}"
    )

    print("\nSaved to:")
    print(OUTPUT_FILE)

    if results:

        print("\nFirst advanced record:")

        print(
            json.dumps(
                results[0],
                indent=4
            )
        )

    print("\n" + "=" * 70)
    print("ADVANCED FEATURE EXTRACTION COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()
