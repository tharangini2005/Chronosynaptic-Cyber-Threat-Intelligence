
import json
from pathlib import Path
from collections import defaultdict
from statistics import mean, stdev

from scapy.all import rdpcap, IP, IPv6, TCP, UDP


# ============================================================
# CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

PCAP_FILE = (

    print(f"Packets skipped: {skipped_packets}")

    # --------------------------------------------------------
    # Extract features
    # --------------------------------------------------------

    feature_records = []

    for flow_key, flow_packets in flows.items():

        (
            forward_source_ip,
            forward_source_port,
            forward_destination_ip,
            forward_destination_port
        ) = first_direction[flow_key]

        protocol = flow_key[2]

        forward_packets = []
        backward_packets = []

        # ----------------------------------------------------
        # Separate directions
        # ----------------------------------------------------

        for packet in flow_packets:

            ip_layer = get_ip_layer(packet)

            if ip_layer is None:
                continue

            source_ip = str(ip_layer.src)
            destination_ip = str(ip_layer.dst)

            source_port, destination_port = get_ports(packet)

            if (
                source_ip == forward_source_ip
                and source_port == forward_source_port
                and destination_ip == forward_destination_ip
                and destination_port == forward_destination_port
            ):

                forward_packets.append(packet)

            else:

                backward_packets.append(packet)

        # ----------------------------------------------------
        # Packet lengths
        # ----------------------------------------------------

        forward_lengths = [
            packet_length(packet)
            for packet in forward_packets
        ]

        backward_lengths = [
            packet_length(packet)
            for packet in backward_packets
        ]

        all_lengths = (
            forward_lengths
            + backward_lengths
        )

        # ----------------------------------------------------
        # Timestamps
        # ----------------------------------------------------

        all_timestamps = [
            float(packet.time)
            for packet in flow_packets
        ]

        if all_timestamps:

            start_time = min(all_timestamps)
            end_time = max(all_timestamps)

            flow_duration = (
                end_time - start_time
            )

        else:

            flow_duration = 0.0

        # ----------------------------------------------------
        # Forward statistics
        # ----------------------------------------------------

        fwd_packet_count = len(
            forward_packets
        )

        fwd_total_bytes = sum(
            forward_lengths
        )

        fwd_len_max = safe_max(
            forward_lengths
        )

        fwd_len_min = safe_min(
            forward_lengths
        )

        fwd_len_mean = safe_mean(
            forward_lengths
        )

        fwd_len_std = safe_std(
            forward_lengths
        )

        # ----------------------------------------------------
        # Backward statistics
        # ----------------------------------------------------

        bwd_packet_count = len(
            backward_packets
        )

        bwd_total_bytes = sum(
            backward_lengths
        )

        bwd_len_max = safe_max(
            backward_lengths
        )

        bwd_len_min = safe_min(
            backward_lengths
        )

        bwd_len_mean = safe_mean(
            backward_lengths
        )

        bwd_len_std = safe_std(
            backward_lengths
        )

        # ----------------------------------------------------
        # Total statistics
        # ----------------------------------------------------

        total_packet_count = (
            fwd_packet_count
            + bwd_packet_count
        )

        total_bytes = (
            fwd_total_bytes
            + bwd_total_bytes
        )

        packet_len_mean = safe_mean(
            all_lengths
        )

        packet_len_std = safe_std(
            all_lengths
        )

        packet_len_variance = safe_variance(
            all_lengths
        )

        packet_len_min = safe_min(
            all_lengths
        )

        packet_len_max = safe_max(
            all_lengths
        )

        # ----------------------------------------------------
        # IAT statistics
        # ----------------------------------------------------

        fwd_iat = calculate_iat_statistics(
            forward_packets
        )

        bwd_iat = calculate_iat_statistics(
            backward_packets
        )

        flow_iat = calculate_iat_statistics(
            flow_packets
        )

        # ----------------------------------------------------
        # TCP flags
        # ----------------------------------------------------

        fin_flag_count = 0
        syn_flag_count = 0
        rst_flag_count = 0
        psh_flag_count = 0
        ack_flag_count = 0
        urg_flag_count = 0

        fwd_psh_flags = 0
        fwd_urg_flags = 0

        for packet in flow_packets:

            flags = get_tcp_flags(packet)

            fin_flag_count += flags["FIN"]
            syn_flag_count += flags["SYN"]
            rst_flag_count += flags["RST"]
            psh_flag_count += flags["PSH"]
            ack_flag_count += flags["ACK"]
            urg_flag_count += flags["URG"]

        for packet in forward_packets:

            flags = get_tcp_flags(packet)

            fwd_psh_flags += flags["PSH"]
            fwd_urg_flags += flags["URG"]

        # ----------------------------------------------------
        # Header lengths
        # ----------------------------------------------------

        fwd_header_lengths = [
            get_tcp_header_length(packet)
            for packet in forward_packets
        ]

        bwd_header_lengths = [
            get_tcp_header_length(packet)
            for packet in backward_packets
        ]

        fwd_header_length = sum(
            fwd_header_lengths
        )

        bwd_header_length = sum(
            bwd_header_lengths
        )

        # ----------------------------------------------------
        # TCP initial window sizes
        # ----------------------------------------------------

        fwd_initial_window = None
        bwd_initial_window = None

        for packet in forward_packets:

            if TCP in packet and "S" in packet[TCP].flags:

                fwd_initial_window = get_tcp_window(
                    packet
                )

                break

        for packet in backward_packets:

            if TCP in packet and "S" in packet[TCP].flags:

                bwd_initial_window = get_tcp_window(
                    packet
                )

                break

        # ----------------------------------------------------
        # Rates
        # ----------------------------------------------------

        flow_bytes_per_second = (
            total_bytes / flow_duration
            if flow_duration > 0
            else 0.0
        )

        flow_packets_per_second = (
            total_packet_count / flow_duration
            if flow_duration > 0
            else 0.0
        )

        fwd_packets_per_second = (
            fwd_packet_count / flow_duration
            if flow_duration > 0
            else 0.0
        )

        bwd_packets_per_second = (
            bwd_packet_count / flow_duration
            if flow_duration > 0
            else 0.0
        )

        down_up_ratio = (
            bwd_packet_count / fwd_packet_count
            if fwd_packet_count > 0
            else 0.0
        )

        average_packet_size = (
            total_bytes / total_packet_count
            if total_packet_count > 0
            else 0.0
        )

        # ----------------------------------------------------
        # Create feature record
        # ----------------------------------------------------

        record = {

            # Flow identity
            "source_ip": forward_source_ip,
            "source_port": forward_source_port,

            "destination_ip": forward_destination_ip,
            "destination_port": forward_destination_port,

            "protocol": protocol,

            # Basic flow
            "flow_duration": flow_duration,

            "total_fwd_packets":
                fwd_packet_count,

            "total_backward_packets":
                bwd_packet_count,

            "total_length_fwd_packets":
                fwd_total_bytes,

            "total_length_bwd_packets":
                bwd_total_bytes,

            # Forward packet lengths
            "fwd_packet_length_max":
                fwd_len_max,

            "fwd_packet_length_min":
                fwd_len_min,

            "fwd_packet_length_mean":
                fwd_len_mean,

            "fwd_packet_length_std":
                fwd_len_std,

            # Backward packet lengths
            "bwd_packet_length_max":
                bwd_len_max,

            "bwd_packet_length_min":
                bwd_len_min,

            "bwd_packet_length_mean":
                bwd_len_mean,

            "bwd_packet_length_std":
                bwd_len_std,

            # Flow rates
            "flow_bytes_per_second":
                flow_bytes_per_second,

            "flow_packets_per_second":
                flow_packets_per_second,

            # Flow IAT
            "flow_iat_mean":
                flow_iat["mean"],

            "flow_iat_std":
                flow_iat["std"],

            "flow_iat_max":
                flow_iat["max"],

            "flow_iat_min":
                flow_iat["min"],

            # Forward IAT
            "fwd_iat_total":
                fwd_iat["total"],

            "fwd_iat_mean":
                fwd_iat["mean"],

            "fwd_iat_std":
                fwd_iat["std"],

            "fwd_iat_max":
                fwd_iat["max"],

            "fwd_iat_min":
                fwd_iat["min"],

            # Backward IAT
            "bwd_iat_total":
                bwd_iat["total"],

            "bwd_iat_mean":
                bwd_iat["mean"],

            "bwd_iat_std":
                bwd_iat["std"],

            "bwd_iat_max":
                bwd_iat["max"],

            "bwd_iat_min":
                bwd_iat["min"],

            # Flags
            "fwd_psh_flags":
                fwd_psh_flags,

            "fwd_urg_flags":
                fwd_urg_flags,

            "fwd_header_length":
                fwd_header_length,

            "bwd_header_length":
                bwd_header_length,

            "fwd_packets_per_second":
                fwd_packets_per_second,

            "bwd_packets_per_second":
                bwd_packets_per_second,

            # Packet statistics
            "min_packet_length":
                packet_len_min,

            "max_packet_length":
                packet_len_max,

            "packet_length_mean":
                packet_len_mean,

            "packet_length_std":
                packet_len_std,

            "packet_length_variance":
                packet_len_variance,

            # TCP flags
            "fin_flag_count":
                fin_flag_count,

            "rst_flag_count":
                rst_flag_count,

            "psh_flag_count":
                psh_flag_count,

            "ack_flag_count":
                ack_flag_count,

            "urg_flag_count":
                urg_flag_count,

            # Ratios / sizes
            "down_up_ratio":
                down_up_ratio,

            "average_packet_size":
                average_packet_size,

            "avg_bwd_segment_size":
                bwd_len_mean,

            "subflow_bwd_bytes":
                bwd_total_bytes,

            # TCP windows
            "init_win_bytes_forward":
                fwd_initial_window,

            "init_win_bytes_backward":
                bwd_initial_window,

            # Additional counters
            "packet_count":
                total_packet_count,

            "total_bytes":
                total_bytes,

            "source_bytes":
                fwd_total_bytes,

            "destination_bytes":
                bwd_total_bytes
        }

        feature_records.append(record)

    # --------------------------------------------------------
    # Save output
    # --------------------------------------------------------

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            feature_records,
            file,
            indent=4
        )

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    print("\nFeature records created:")
    print(len(feature_records))

    print("\nSaved to:")
    print(OUTPUT_FILE)

    if feature_records:

        print("\nFirst bidirectional flow:")

        print(
            json.dumps(
                feature_records[0],
                indent=4
            )
        )

    print("\n" + "=" * 70)
    print("BIDIRECTIONAL FEATURE EXTRACTION COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()



