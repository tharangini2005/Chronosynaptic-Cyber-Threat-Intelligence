import json
import pickle
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]

PACKET_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_packet_features.json"
)

ADVANCED_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_advanced_features.json"
)

FEATURE_NAMES_FILE = (
    PROJECT_ROOT
    / "models"
    / "feature_names.pkl"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_cicids_features.csv"
)


ADVANCED_FEATURES = [
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min"
]


def make_flow_key(record):

    endpoint_a = (
        str(record["source_ip"]),
        int(record["source_port"])
    )

    endpoint_b = (
        str(record["destination_ip"]),
        int(record["destination_port"])
    )

    protocol = str(
        record["protocol"]
    )

    if endpoint_a <= endpoint_b:
        first = endpoint_a
        second = endpoint_b
    else:
        first = endpoint_b
        second = endpoint_a

    return (
        first[0],
        first[1],
        second[0],
        second[1],
        protocol
    )


def load_json(path):

    with open(
        path,
        "r",
        encoding="utf-8"
    ) as file:

        return json.load(file)


def load_feature_names():

    with open(
        FEATURE_NAMES_FILE,
        "rb"
    ) as file:

        return pickle.load(file)


def main():

    print("=" * 70)
    print("       CICIDS 62-FEATURE LIVE MAPPER")
    print("=" * 70)

    # --------------------------------------------------------
    # Check files
    # --------------------------------------------------------

    for path in [
        PACKET_FILE,
        ADVANCED_FILE,
        FEATURE_NAMES_FILE
    ]:

        if not path.exists():

            print("\nERROR: Required file not found:")
            print(path)

            return

    # --------------------------------------------------------
    # Load data
    # --------------------------------------------------------

    print("\nLoading packet features...")

    packet_records = load_json(
        PACKET_FILE
    )

    print(
        f"Packet feature records: "
        f"{len(packet_records)}"
    )

    print("\nLoading advanced features...")

    advanced_records = load_json(
        ADVANCED_FILE
    )

    print(
        f"Advanced feature records: "
        f"{len(advanced_records)}"
    )

    print("\nLoading trained feature order...")

    feature_names = load_feature_names()

    print(
        f"Required model features: "
        f"{len(feature_names)}"
    )

    # --------------------------------------------------------
    # Index advanced records by flow identity
    # --------------------------------------------------------

    advanced_lookup = {}

    for record in advanced_records:

        key = make_flow_key(record)

        advanced_lookup[key] = record

    print(
        f"\nAdvanced flow index: "
        f"{len(advanced_lookup)}"
    )

    # --------------------------------------------------------
    # Merge
    # --------------------------------------------------------

    merged_records = []

    matched = 0
    unmatched = 0

    for packet_record in packet_records:

        key = make_flow_key(
            packet_record
        )

        advanced_record = (
            advanced_lookup.get(key)
        )

        if advanced_record is None:

            unmatched += 1

            # We do NOT silently invent
            # advanced features.
            continue

        matched += 1

        record = dict(
            packet_record
        )

        record.update(
            {
                "act_data_pkt_fwd":
                    advanced_record[
                        "act_data_pkt_fwd"
                    ],

                "min_seg_size_forward":
                    advanced_record[
                        "min_seg_size_forward"
                    ],

                "Active Mean":
                    advanced_record[
                        "active_mean"
                    ],

                "Active Std":
                    advanced_record[
                        "active_std"
                    ],

                "Active Max":
                    advanced_record[
                        "active_max"
                    ],

                "Active Min":
                    advanced_record[
                        "active_min"
                    ],

                "Idle Mean":
                    advanced_record[
                        "idle_mean"
                    ],

                "Idle Std":
                    advanced_record[
                        "idle_std"
                    ],

                "Idle Max":
                    advanced_record[
                        "idle_max"
                    ],

                "Idle Min":
                    advanced_record[
                        "idle_min"
                    ]
            }
        )

        merged_records.append(
            record
        )

    print("\nFlow matching:")
    print(f"Matched flows   : {matched}")
    print(f"Unmatched flows : {unmatched}")

    if unmatched > 0:

        print(
            "\nWARNING:"
        )

        print(
            "Some packet flows did not have "
            "matching advanced features."
        )

    # --------------------------------------------------------
    # CICIDS feature mapping
    # --------------------------------------------------------

    rows = []

    for record in merged_records:

        row = {

            "Destination Port":
                record["destination_port"],

            "Flow Duration":
                record["flow_duration"],

            "Total Fwd Packets":
                record["total_fwd_packets"],

            "Total Backward Packets":
                record["total_backward_packets"],

            "Total Length of Fwd Packets":
                record[
                    "total_length_fwd_packets"
                ],

            "Total Length of Bwd Packets":
                record[
                    "total_length_bwd_packets"
                ],

            "Fwd Packet Length Max":
                record[
                    "fwd_packet_length_max"
                ],

            "Fwd Packet Length Min":
                record[
                    "fwd_packet_length_min"
                ],

            "Fwd Packet Length Mean":
                record[
                    "fwd_packet_length_mean"
                ],

            "Fwd Packet Length Std":
                record[
                    "fwd_packet_length_std"
                ],

            "Bwd Packet Length Max":
                record[
                    "bwd_packet_length_max"
                ],

            "Bwd Packet Length Min":
                record[
                    "bwd_packet_length_min"
                ],

            "Bwd Packet Length Mean":
                record[
                    "bwd_packet_length_mean"
                ],

            "Bwd Packet Length Std":
                record[
                    "bwd_packet_length_std"
                ],

            "Flow Bytes/s":
                record[
                    "flow_bytes_per_second"
                ],

            "Flow Packets/s":
                record[
                    "flow_packets_per_second"
                ],

            "Flow IAT Mean":
                record[
                    "flow_iat_mean"
                ],

            "Flow IAT Std":
                record[
                    "flow_iat_std"
                ],

            "Flow IAT Max":
                record[
                    "flow_iat_max"
                ],

            "Flow IAT Min":
                record[
                    "flow_iat_min"
                ],

            "Fwd IAT Total":
                record[
                    "fwd_iat_total"
                ],

            "Fwd IAT Mean":
                record[
                    "fwd_iat_mean"
                ],

            "Fwd IAT Std":
                record[
                    "fwd_iat_std"
                ],

            "Fwd IAT Max":
                record[
                    "fwd_iat_max"
                ],

            "Fwd IAT Min":
                record[
                    "fwd_iat_min"
                ],

            "Bwd IAT Total":
                record[
                    "bwd_iat_total"
                ],

            "Bwd IAT Mean":
                record[
                    "bwd_iat_mean"
                ],

            "Bwd IAT Std":
                record[
                    "bwd_iat_std"
                ],

            "Bwd IAT Max":
                record[
                    "bwd_iat_max"
                ],

            "Bwd IAT Min":
                record[
                    "bwd_iat_min"
                ],

            "Fwd PSH Flags":
                record[
                    "fwd_psh_flags"
                ],

            "Fwd URG Flags":
                record[
                    "fwd_urg_flags"
                ],

            "Fwd Header Length":
                record[
                    "fwd_header_length"
                ],

            "Bwd Header Length":
                record[
                    "bwd_header_length"
                ],

            "Fwd Packets/s":
                record[
                    "fwd_packets_per_second"
                ],

            "Bwd Packets/s":
                record[
                    "bwd_packets_per_second"
                ],

            "Min Packet Length":
                record[
                    "min_packet_length"
                ],

            "Max Packet Length":
                record[
                    "max_packet_length"
                ],

            "Packet Length Mean":
                record[
                    "packet_length_mean"
                ],

            "Packet Length Std":
                record[
                    "packet_length_std"
                ],

            "Packet Length Variance":
                record[
                    "packet_length_variance"
                ],

            "FIN Flag Count":
                record[
                    "fin_flag_count"
                ],

            "RST Flag Count":
                record[
                    "rst_flag_count"
                ],

            "PSH Flag Count":
                record[
                    "psh_flag_count"
                ],

            "ACK Flag Count":
                record[
                    "ack_flag_count"
                ],

            "URG Flag Count":
                record[
                    "urg_flag_count"
                ],

            "Down/Up Ratio":
                record[
                    "down_up_ratio"
                ],

            "Average Packet Size":
                record[
                    "average_packet_size"
                ],

            "Avg Bwd Segment Size":
                record[
                    "avg_bwd_segment_size"
                ],

            "Subflow Bwd Bytes":
                record[
                    "subflow_bwd_bytes"
                ],

            "Init_Win_bytes_forward":
                record[
                    "init_win_bytes_forward"
                ],

            "Init_Win_bytes_backward":
                record[
                    "init_win_bytes_backward"
                ],

            "act_data_pkt_fwd":
                record[
                    "act_data_pkt_fwd"
                ],

            "min_seg_size_forward":
                record[
                    "min_seg_size_forward"
                ],

            "Active Mean":
                record[
                    "Active Mean"
                ],

            "Active Std":
                record[
                    "Active Std"
                ],

            "Active Max":
                record[
                    "Active Max"
                ],

            "Active Min":
                record[
                    "Active Min"
                ],

            "Idle Mean":
                record[
                    "Idle Mean"
                ],

            "Idle Std":
                record[
                    "Idle Std"
                ],

            "Idle Max":
                record[
                    "Idle Max"
                ],

            "Idle Min":
                record[
                    "Idle Min"
                ]
        }

        rows.append(row)

    df = pd.DataFrame(rows)

    # --------------------------------------------------------
    # Verify all 62 features
    # --------------------------------------------------------

    missing = [
        feature
        for feature in feature_names
        if feature not in df.columns
    ]

    if missing:

        print("\nERROR: Missing model features:")

        for feature in missing:
            print("-", feature)

        return

    # Exact training order
    df = df[feature_names]

    # --------------------------------------------------------
    # Numeric validation
    # --------------------------------------------------------

    for column in df.columns:

        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    infinite_count = 0

    for column in df.columns:

        infinite_count += (
            df[column]
            .isin([float("inf"), float("-inf")])
            .sum()
        )

    nan_count = int(
        df.isna().sum().sum()
    )

    print("\nData validation:")
    print(f"NaN values      : {nan_count}")
    print(f"Infinite values : {infinite_count}")

    # Replace invalid numeric values.
    df = df.replace(
        [float("inf"), float("-inf")],
        0
    )

    df = df.fillna(0)

    # --------------------------------------------------------
    # Final verification
    # --------------------------------------------------------

    print("\nFinal feature matrix:")
    print(f"Rows    : {df.shape[0]}")
    print(f"Columns : {df.shape[1]}")

    if list(df.columns) == list(feature_names):

        print(
            "\nFeature order: VERIFIED"
        )

    else:

        print(
            "\nERROR: Feature order mismatch."
        )

        return

    # --------------------------------------------------------
    # Save
    # --------------------------------------------------------

    df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\nSaved to:")
    print(OUTPUT_FILE)

    print("\nFirst row:")

    print(
        df.iloc[0].to_string()
    )

    print("\n" + "=" * 70)
    print("CICIDS LIVE FEATURE MAPPING COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()